package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type ddnsIPv6Options struct {
	Interface  string
	Filter     string
	Smart      bool
	Preference string
	Verify     bool
	Targets    string
	CurrentIP  string
}

type ddnsIPv6AddrInfo struct {
	IP                string `json:"ip"`
	State             string `json:"state"`
	Temporary         bool   `json:"temporary"`
	PreferredLifetime uint32 `json:"preferredLifetime"`
	ValidLifetime     uint32 `json:"validLifetime"`
	Reason            string `json:"reason"`
	Probe             string `json:"probe"`
}

type ddnsIPv6Selection struct {
	IP        string             `json:"ip"`
	Addresses []ddnsIPv6AddrInfo `json:"addresses"`
	Message   string             `json:"msg,omitempty"`
	Err       error              `json:"-"`
}

var ddnsNumericFilterRe = regexp.MustCompile(`^[+-]?\d+$`)

func ddnsReadNetlinkIPv6() map[string]struct {
	flags     uint32
	preferred uint32
	valid     uint32
	hasCache  bool
} {
	out := map[string]struct {
		flags     uint32
		preferred uint32
		valid     uint32
		hasCache  bool
	}{}
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_INET6)
	if err != nil {
		return out
	}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return out
	}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWADDR || len(m.Data) < 8 {
			continue
		}
		if m.Data[0] != syscall.AF_INET6 {
			continue
		}
		ifindex := binary.LittleEndian.Uint32(m.Data[4:8])
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}
		var ip net.IP
		var flags uint32
		var pref, valid uint32
		hasCache := false
		hasFlags := false
		for _, a := range attrs {
			switch a.Attr.Type {
			case syscall.IFA_ADDRESS, syscall.IFA_LOCAL:
				if len(a.Value) == 16 && ip == nil {
					ip = net.IP(append([]byte(nil), a.Value...))
				}
			case 8:
				if len(a.Value) >= 4 {
					flags = binary.LittleEndian.Uint32(a.Value[:4])
					hasFlags = true
				}
			case syscall.IFA_CACHEINFO:
				if len(a.Value) >= 16 {
					pref = binary.LittleEndian.Uint32(a.Value[0:4])
					valid = binary.LittleEndian.Uint32(a.Value[4:8])
					hasCache = true
				}
			}
		}
		if !hasFlags {
			flags = uint32(m.Data[2])
		}
		if ip == nil {
			continue
		}
		out[ip.String()+"|"+strconv.FormatUint(uint64(ifindex), 10)] = struct {
			flags     uint32
			preferred uint32
			valid     uint32
			hasCache  bool
		}{flags: flags, preferred: pref, valid: valid, hasCache: hasCache}
	}
	return out
}

func ddnsStateFromFlags(flags uint32, pref, valid uint32, hasCache bool) string {
	if flags&0x40 != 0 {
		return "tentative"
	}
	if flags&0x20 != 0 || (hasCache && pref == 0) {
		return "deprecated"
	}
	return "preferred"
}

func ddnsIsPublicIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil || ip.To16() == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip.IsPrivate() {
		return false
	}
	if !ip.IsGlobalUnicast() {
		return false
	}
	return true
}

func ddnsProbeIPv6Targets(ip string, targets string) string {
	var list []string
	for _, line := range strings.FieldsFunc(targets, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';' || r == ' '
	}) {
		if t := strings.TrimSpace(line); t != "" {
			list = append(list, t)
		}
	}
	if len(list) == 0 {
		return "passed"
	}
	parsed := net.ParseIP(ip)
	for _, t := range list {
		if !strings.Contains(t, ":") {
			t = net.JoinHostPort(t, "443")
		} else if _, _, err := net.SplitHostPort(t); err != nil {
			host := strings.Trim(t, "[]")
			if net.ParseIP(host) != nil {
				t = net.JoinHostPort(host, "443")
			}
		}
		d := net.Dialer{Timeout: 1200 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: parsed}}
		conn, err := d.Dial("tcp6", t)
		if err == nil {
			conn.Close()
			return "passed"
		}
	}
	return "failed"
}

func selectLocalIPv6Address(opts ddnsIPv6Options, currentIP string) ddnsIPv6Selection {
	res := ddnsIPv6Selection{Addresses: []ddnsIPv6AddrInfo{}}
	pref := strings.ToLower(strings.TrimSpace(opts.Preference))
	if pref == "" {
		pref = "stable"
	}
	switch pref {
	case "stable", "shortest", "longest":
	default:
		msg := fmt.Sprintf("IPv6 地址优先选择方式无效：%s。", opts.Preference)
		res.Message = msg
		res.Err = fmt.Errorf("%s", msg)
		return res
	}
	if opts.Filter != "" && ddnsNumericFilterRe.MatchString(strings.TrimSpace(opts.Filter)) {
		msg := "按数字序号选择地址需要使用传统选择模式。"
		res.Message = msg
		res.Err = fmt.Errorf("%s", msg)
		return res
	}
	var filterRx *regexp.Regexp
	if opts.Filter != "" {
		rx, err := regexp.Compile(opts.Filter)
		if err != nil {
			msg := "IPv6 地址筛选条件无效。"
			res.Message = msg
			res.Err = fmt.Errorf("%s", msg)
			return res
		}
		filterRx = rx
	}
	ifc, err := net.InterfaceByName(opts.Interface)
	if err != nil {
		res.Err = err
		res.Message = err.Error()
		return res
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		res.Err = err
		res.Message = err.Error()
		return res
	}
	nl := ddnsReadNetlinkIPv6()
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.To4() != nil || ip.To16() == nil {
			continue
		}
		ip = ip.To16()
		ipStr := ip.String()
		entry := ddnsIPv6AddrInfo{
			IP:                ipStr,
			PreferredLifetime: 4294967295,
			ValidLifetime:     4294967295,
			State:             "preferred",
		}
		key := ipStr + "|" + strconv.Itoa(ifc.Index)
		if info, ok := nl[key]; ok {
			entry.Temporary = info.flags&0x02 != 0
			entry.State = ddnsStateFromFlags(info.flags, info.preferred, info.valid, info.hasCache)
			if info.hasCache {
				entry.PreferredLifetime = info.preferred
				entry.ValidLifetime = info.valid
			}
		}
		switch {
		case !ddnsIsPublicIPv6(ip):
			entry.Reason = "notPublic"
		case entry.State != "preferred":
			entry.Reason = "filtered"
		case opts.Smart && entry.Temporary:
			entry.Reason = "filtered"
		case filterRx != nil && !filterRx.MatchString(ipStr):
			entry.Reason = "filtered"
		default:
			entry.Reason = "candidate"
		}
		res.Addresses = append(res.Addresses, entry)
	}
	// Verify candidates via configured probe targets.
	if opts.Verify && strings.TrimSpace(opts.Targets) != "" {
		for i := range res.Addresses {
			if res.Addresses[i].Reason != "candidate" {
				continue
			}
			probe := ddnsProbeIPv6Targets(res.Addresses[i].IP, opts.Targets)
			res.Addresses[i].Probe = probe
			if probe != "passed" {
				res.Addresses[i].Reason = "filtered"
			}
		}
	}
	candidates := make([]int, 0)
	for i := range res.Addresses {
		if res.Addresses[i].Reason == "candidate" {
			candidates = append(candidates, i)
		}
	}
	if len(candidates) == 0 {
		msg := "没有符合筛选条件且处于首选状态的公网 IPv6 地址。"
		res.Message = msg
		res.Err = fmt.Errorf("%s", msg)
		return res
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a := res.Addresses[candidates[i]]
		b := res.Addresses[candidates[j]]
		switch pref {
		case "shortest":
			if len(a.IP) != len(b.IP) {
				return len(a.IP) < len(b.IP)
			}
		case "longest":
			if len(a.IP) != len(b.IP) {
				return len(a.IP) > len(b.IP)
			}
		default:
			if currentIP != "" {
				if a.IP == currentIP && b.IP != currentIP {
					return true
				}
				if b.IP == currentIP && a.IP != currentIP {
					return false
				}
			}
			if a.ValidLifetime != b.ValidLifetime {
				return a.ValidLifetime > b.ValidLifetime
			}
			if a.PreferredLifetime != b.PreferredLifetime {
				return a.PreferredLifetime > b.PreferredLifetime
			}
			if len(a.IP) != len(b.IP) {
				return len(a.IP) < len(b.IP)
			}
		}
		return a.IP < b.IP
	})
	selIdx := candidates[0]
	res.Addresses[selIdx].Reason = "selected"
	res.IP = res.Addresses[selIdx].IP
	return res
}
