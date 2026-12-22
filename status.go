package main

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var appLocation = time.Local

func currentTimeRFC3339Nano() string {
	return time.Now().In(appLocation).Format(time.RFC3339Nano)
}

func loadLocation(name string) *time.Location {
	if name == "" {
		return time.Local
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.Local
	}
	return loc
}

func infoResponse() map[string]any {
	return map[string]any{
		"info": map[string]any{
			"RunMode":       "prod",
			"AppName":       "Lucky",
			"Version":       Version,
			"VersionName":   "lucky",
			"ReleaseProduct": "lucky",
			"OS":            "linux",
			"ARCH":          "x86_64",
			"Date":          "2026-12-07 22:34:11",
			"GoVersion":     "go1.27.4",
			"MD5":           "",
		},
		"ret": 0,
	}
}

func moduleOverview() map[string]any {
	return map[string]any{"modules": []any{}, "ret": 0}
}

func hostOverview() map[string]any {
	entries, _ := os.ReadDir("/proc")
	total, running := 0, 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		total++
		if b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat")); err == nil {
			s := string(b)
			if i := strings.LastIndex(s, ") "); i >= 0 && i+2 < len(s) {
				state := s[i+2]
				if state == 'R' || state == 'S' || state == 'D' {
					running++
				}
			}
		}
	}
	established := countProcNetTCP("01")
	totalConn := countProcNetTCP("")
	if total == 0 {
		total = 1
		running = 1
	}
	return map[string]any{
		"overview": map[string]any{
			"totalProcesses":      total,
			"runningProcesses":    running,
			"listeningProcesses":  running,
			"totalConnections":    totalConn,
			"externalConnections": 0,
			"listeningConnections": countProcNetTCP("0A"),
			"establishedCount":    established,
		},
		"ret": 0,
	}
}

func countProcNetTCP(wantState string) int {
	total := 0
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		lines := strings.Split(string(b), "\n")
		for i, line := range lines {
			if i == 0 || strings.TrimSpace(line) == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			st := fields[3]
			if wantState == "" || st == wantState {
				total++
			}
		}
	}
	return total
}

func hostProcesses() map[string]any {
	entries, _ := os.ReadDir("/proc")
	list := make([]map[string]any, 0, 64)
	myPID := os.Getpid()
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		procDir := filepath.Join("/proc", e.Name())
		nameBytes, _ := os.ReadFile(filepath.Join(procDir, "comm"))
		name := strings.TrimSpace(string(nameBytes))
		if name == "" {
			continue
		}
		cmdBytes, _ := os.ReadFile(filepath.Join(procDir, "cmdline"))
		cmd := strings.TrimSpace(strings.ReplaceAll(strings.TrimRight(string(cmdBytes), "\x00"), "\x00", " "))
		if cmd == "" {
			cmd = name
		}
		status := "sleep"
		if stBytes, err := os.ReadFile(filepath.Join(procDir, "stat")); err == nil {
			st := string(stBytes)
			if i := strings.LastIndex(st, ") "); i >= 0 && i+2 < len(st) {
				switch st[i+2] {
				case 'R':
					status = "running"
				case 'S', 'D':
					status = "sleep"
				case 'Z':
					status = "zombie"
				case 'T':
					status = "stopped"
				}
			}
		}
		memBytes := uint64(0)
		username := ""
		if stBytes, err := os.ReadFile(filepath.Join(procDir, "status")); err == nil {
			for _, line := range strings.Split(string(stBytes), "\n") {
				if strings.HasPrefix(line, "VmRSS:") {
					fields := strings.Fields(line)
					if len(fields) >= 2 {
						kb, _ := strconv.ParseUint(fields[1], 10, 64)
						memBytes = kb * 1024
					}
				}
				if strings.HasPrefix(line, "Uid:") && username == "" {
					fields := strings.Fields(line)
					if len(fields) >= 2 {
						username = fields[1]
					}
				}
			}
		}
		if username == "" {
			username = "root"
		}
		list = append(list, map[string]any{
			"pid":       pid,
			"name":      name,
			"username":  username,
			"status":    status,
			"cpuPercent": 0,
			"memoryBytes": memBytes,
			"command":   cmd,
			"startedAt": time.Now().Unix(),
			"listeningPorts": []int{},
			"listeningEndpoints": []any{},
			"isCurrentProcess": pid == myPID,
		})
		if len(list) >= 200 {
			break
		}
	}
	if len(list) == 0 {
		list = append(list, map[string]any{
			"pid": os.Getpid(), "name": "lucky", "username": "root", "status": "running",
			"cpuPercent": 0, "memoryBytes": 0, "command": strings.Join(os.Args, " "),
			"startedAt": time.Now().Unix(), "listeningPorts": []int{}, "listeningEndpoints": []any{},
			"isCurrentProcess": true,
		})
	}
	return map[string]any{
		"list":     list,
		"page":     1,
		"pageSize": len(list),
		"ret":      0,
		"summary": map[string]any{
			"totalProcesses": len(list),
			"runningProcesses": len(list),
		},
		"total": len(list),
	}
}

func mountFileSystem(mountPoint string) string {
	b, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return "ext4"
	}
	best := ""
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[1] == mountPoint {
			best = fields[2]
		}
	}
	if best == "" {
		return "overlay"
	}
	return best
}

func volumeFor(mountPoint string, automatic bool) map[string]any {
	var st syscall.Statfs_t
	if err := syscall.Statfs(mountPoint, &st); err != nil {
		return nil
	}
	bsize := uint64(st.Bsize)
	total := st.Blocks * bsize
	free := st.Bfree * bsize
	available := st.Bavail * bsize
	used := total - free
	idSum := md5.Sum([]byte(mountPoint))
	now := currentTimeRFC3339Nano()
	return map[string]any{
		"id": hex.EncodeToString(idSum[:]),
		"mountPoint": mountPoint,
		"fileSystem": mountFileSystem(mountPoint),
		"automatic": automatic,
		"total": total,
		"used": used,
		"available": available,
		"state": "available",
		"sampledAt": now,
		"lastAvailableAt": now,
	}
}

func storageCapacity() map[string]any {
	volumes := make([]map[string]any, 0, 2)
	choices := make([]map[string]any, 0, 2)
	if v := volumeFor("/", true); v != nil {
		volumes = append(volumes, v)
		choices = append(choices, map[string]any{"id": v["id"], "mountPoint": "/", "fileSystem": v["fileSystem"], "automatic": true})
	}
	if _, err := os.Stat("/workspace"); err == nil {
		if v := volumeFor("/workspace", true); v != nil {
			volumes = append(volumes, v)
			choices = append(choices, map[string]any{"id": v["id"], "mountPoint": "/workspace", "fileSystem": v["fileSystem"], "automatic": true})
		}
	}
	return map[string]any{
		"capacity": map[string]any{
			"mode":    "auto",
			"state":   "available",
			"volumes": volumes,
			"choices": choices,
		},
		"ret": 0,
	}
}

func historyMeta() map[string]any {
	return readEmbeddedJSON("status_history_meta.json")
}

func logsCenterStats(cfg *ConfigManager, logs *LogBuffer) map[string]any {
	tmpl := map[string]any{"associations": map[string]any{}, "ret": 0, "stats": map[string]any{
		"streamsTotal": 0, "streamsLocalEnabled": 0, "streamsOrphan": 0, "streamsDisabled": 0,
		"memoryRecords": logs.Count(), "localUsedBytes": 0, "localFileCount": 0, "locations": []any{},
	}}
	if b, err := embeddedData.ReadFile("data/logscenter_stats.json"); err == nil {
		var parsed map[string]any
		if json.Unmarshal(b, &parsed) == nil {
			tmpl = parsed
		}
	}
	if stats, ok := tmpl["stats"].(map[string]any); ok {
		stats["memoryRecords"] = logs.Count()
		if locs, ok := stats["locations"].([]any); ok && len(locs) > 0 {
			if loc, ok := locs[0].(map[string]any); ok {
				loc["root"] = filepath.Join(cfg.dataDir, "logs")
				loc["name"] = "Default"
				loc["key"] = "default"
			}
		}
	}
	return tmpl
}

func resourceUsage(logs *LogBuffer) map[string]any {
	return map[string]any{
		"ret": 0,
		"usage": map[string]any{
			"loginChallenges": map[string]any{"active": 0, "maxActive": 4096},
			"sampledAt": time.Now().UnixMilli(),
		},
	}
}

func toJSONBytes(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func logStartupMessage(format string, args ...any) string {
	return fmt.Sprintf(format, args...)
}
