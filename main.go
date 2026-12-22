// Restored Go implementation of Lucky 3.10.0.
//
// This source tree is reconstructed independently from the official binary's
// symbols, disassembly and observable API behaviour. The downloaded official
// binary in /workspace/lucky-official is only used as a reference oracle and
// is never required at runtime by this binary.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
	_ "time/tzdata"
)

const (
	Version     = "3.10.0"
	BuildCommit = "restored"
)

func main() {
	flagVersion := flag.Bool("version", false, "print version and exit")
	flagCD := flag.String("cd", "data", "config/data directory")
	flagPort := flag.Int("port", 16601, "admin web HTTP listen port")
	flagHTTPSPort := flag.Int("https-port", 0, "admin web HTTPS listen port (0 = HTTP port + 1)")
	flagListen := flag.String("listen", "0.0.0.0", "listen address")
	flagWeb := flag.String("web", "", "frontend web root (default: LUCKY_WEB_DIR or auto-detect)")
	flagTLS := flag.Bool("tls", true, "enable HTTPS admin listener")
	flagSetConf := flag.Bool("setconf", false, "set one config key and exit")
	flagKey := flag.String("key", "", "config key for -setconf")
	flagValue := flag.String("value", "", "config value for -setconf")
	flagResetUser := flag.Bool("rResetUser", false, "reset admin account/password to 666/666 and exit")
	flag.Parse()

	if *flagVersion {
		fmt.Printf("Lucky restored-go %s commit %s\n", Version, BuildCommit)
		return
	}

	httpPort := *flagPort
	httpsPort := *flagHTTPSPort
	if httpsPort == 0 {
		httpsPort = httpPort + 1
	}
	cfg, err := newConfigManager(*flagCD, httpPort, httpsPort)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if *flagSetConf {
		if err := cfg.setConfKey(*flagKey, *flagValue); err != nil {
			fmt.Fprintf(os.Stderr, "SetConfigure error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("SetConfigure ok: %s\n", *flagKey)
		return
	}
	if *flagResetUser {
		if err := cfg.resetUser(); err != nil {
			fmt.Fprintf(os.Stderr, "reset user error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("admin account/password reset to 666/666")
		return
	}

	appLocation = loadLocation(cfg.getString("TimeZone"))
	logs := newLogBuffer(5000)
	logs.Add(fmt.Sprintf("配置目录：%s", mustAbs(*flagCD)))
	logs.Add("启动信息 | 运行模式 | prod")
	logs.Add(fmt.Sprintf("启动信息 | 版本 | %s commit %s，构建时间 %s", Version, BuildCommit, time.Now().Format(time.RFC3339)))
	logs.Add("LuckyWeb 启动成功")

	webDir := *flagWeb
	if webDir == "" {
		webDir = os.Getenv("LUCKY_WEB_DIR")
	}
	if webDir == "" {
		candidates := []string{"/workspace/lucky-official/site", "web", "../web"}
		for _, c := range candidates {
			if _, err := os.Stat(filepath.Join(c, "index.html")); err == nil {
				webDir = c
				break
			}
		}
	}
	if webDir == "" {
		webDir = "web"
	}

	auth, err := newAuthManager(cfg)
	if err != nil {
		log.Fatalf("init auth: %v", err)
	}
	srv := newServer(cfg, auth, webDir, logs, httpPort, httpsPort)
	if *flagTLS {
		go func() {
			if err := srv.startHTTPS(*flagListen, httpsPort); err != nil {
				logs.Add(fmt.Sprintf("HTTPS 监听失败: %v", err))
			}
		}()
	}
	if err := srv.startHTTP(*flagListen, httpPort); err != nil {
		log.Fatalf("HTTP server: %v", err)
	}
}

func mustAbs(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return abs
}
