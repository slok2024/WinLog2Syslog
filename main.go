package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName  = "WinLog2Syslog"
	psFieldSep   = "\x1e" // PowerShell 记录分隔符 (RS)，日志正文里不会出现
	psTimeLayout = "2006-01-02T15:04:05.0000000Z"
	maxLogBytes  = 10 * 1024 * 1024 // 本地运行日志超过 10MB 自动轮转
)

type Config struct {
	Server                string   `json:"server"`
	Port                  int      `json:"port"`
	Protocol              string   `json:"protocol"` // udp | tcp | tls
	TLSInsecureSkipVerify bool     `json:"tls_insecure_skip_verify"`
	Format                string   `json:"format"` // rfc5424 | rfc3164
	Facility              int      `json:"facility"`
	Hostname              string   `json:"hostname"`
	AppName               string   `json:"app_name"`
	Channels              []string `json:"channels"`
	ExcludeEventIDs       []int    `json:"exclude_event_ids"`
	MinLevel              int      `json:"min_level"` // 0=all, 1=crit, 2=err, 3=warn, 4=info
	PollIntervalSec       int      `json:"poll_interval_sec"`
	StateFile             string   `json:"state_file"`
	LogFile               string   `json:"log_file"`
	ConnectTimeoutSec     int      `json:"connect_timeout_sec"`
	LegacyMode            string   `json:"legacy_mode"` // auto | modern | classic
	MaxEventsPerPoll      int      `json:"max_events_per_poll"`
	SpoolDir              string   `json:"spool_dir"`
	MaxSpoolMB            int      `json:"max_spool_mb"`
	Reliable              bool     `json:"reliable"`
}

type State struct {
	LastTime map[string]string `json:"last_time"` // channel -> RFC3339Nano
}

type WinEvent struct {
	TimeCreated string `json:"TimeCreated"`
	Id          int    `json:"Id"`
	Level       int    `json:"Level"`
	Provider    string `json:"ProviderName"`
	Message     string `json:"Message"`
}

type Forwarder struct {
	cfg     Config
	state   State
	mu      sync.Mutex
	logger  *os.File
	baseDir string
}

func defaultConfig() Config {
	host, _ := os.Hostname()
	if host == "" {
		host = "windows-host"
	}
	return Config{
		Server:                "127.0.0.1",
		Port:                  514,
		Protocol:              "tcp",
		TLSInsecureSkipVerify: true,
		Format:                "rfc5424",
		Facility:              1,
		Hostname:              host,
		AppName:               "WinEventLog",
		Channels:              []string{"Security", "System", "Application"},
		ExcludeEventIDs:       []int{7036},
		MinLevel:              0,
		PollIntervalSec:       5,
		StateFile:             "state.json",
		LogFile:               "winlog2syslog.log",
		ConnectTimeoutSec:     5,
		LegacyMode:            "auto",
		MaxEventsPerPoll:      500,
		SpoolDir:              "spool",
		MaxSpoolMB:            100,
		Reliable:              true,
	}
}

func exeDir() string {
	p, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(p)
}

func resolvePath(base, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}

func loadConfig(path string) (Config, error) {
	cfg := defaultConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, err
	}
	cfg.Protocol = strings.ToLower(strings.TrimSpace(cfg.Protocol))
	cfg.Format = strings.ToLower(strings.TrimSpace(cfg.Format))
	cfg.LegacyMode = strings.ToLower(strings.TrimSpace(cfg.LegacyMode))
	if cfg.LegacyMode == "" {
		cfg.LegacyMode = "auto"
	}
	if cfg.Protocol == "" {
		cfg.Protocol = "tcp"
	}
	if cfg.Format == "" {
		cfg.Format = "rfc5424"
	}
	if cfg.PollIntervalSec <= 0 {
		cfg.PollIntervalSec = 5
	}
	if cfg.ConnectTimeoutSec <= 0 {
		cfg.ConnectTimeoutSec = 5
	}
	if cfg.MaxEventsPerPoll <= 0 {
		cfg.MaxEventsPerPoll = 500
	}
	if cfg.MaxSpoolMB <= 0 {
		cfg.MaxSpoolMB = 100
	}
	if cfg.SpoolDir == "" {
		cfg.SpoolDir = "spool"
	}
	if cfg.Hostname == "" {
		h, _ := os.Hostname()
		cfg.Hostname = h
	}
	if len(cfg.Channels) == 0 {
		cfg.Channels = []string{"Security", "System", "Application"}
	}
	return cfg, nil
}

func (f *Forwarder) rotateLog() {
	if f.logger == nil {
		return
	}
	info, err := f.logger.Stat()
	if err != nil || info.Size() < maxLogBytes {
		return
	}
	_ = f.logger.Close()
	p := resolvePath(f.baseDir, f.cfg.LogFile)
	_ = os.Rename(p, p+".1")
	f.logger, _ = os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
}

func (f *Forwarder) logf(level, msg string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := fmt.Sprintf("%s [%s] %s\n", time.Now().Format("2006-01-02 15:04:05"), level, msg)
	if f.logger != nil {
		_, _ = f.logger.WriteString(line)
		f.rotateLog()
	}
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		fmt.Print(line)
	}
}

func (f *Forwarder) loadState() {
	p := resolvePath(f.baseDir, f.cfg.StateFile)
	b, err := os.ReadFile(p)
	if err != nil {
		f.state = State{LastTime: map[string]string{}}
		return
	}
	_ = json.Unmarshal(b, &f.state)
	if f.state.LastTime == nil {
		f.state.LastTime = map[string]string{}
	}
}

func (f *Forwarder) saveState() {
	p := resolvePath(f.baseDir, f.cfg.StateFile)
	b, _ := json.MarshalIndent(f.state, "", "  ")
	_ = os.WriteFile(p, b, 0644)
}

func mapSeverity(winLevel int) int {
	switch winLevel {
	case 1:
		return 2 // Critical
	case 2:
		return 3 // Error
	case 3:
		return 4 // Warning
	default:
		return 6 // Informational
	}
}

func (f *Forwarder) isExcluded(id int) bool {
	for _, x := range f.cfg.ExcludeEventIDs {
		if x == id {
			return true
		}
	}
	return false
}

func (f *Forwarder) buildSyslogMsg(ch string, ev WinEvent) string {
	pri := f.cfg.Facility*8 + mapSeverity(ev.Level)
	cleanMsg := strings.ReplaceAll(ev.Message, "\r", " ")
	cleanMsg = strings.ReplaceAll(cleanMsg, "\n", " ")
	cleanMsg = strings.TrimSpace(cleanMsg)
	if cleanMsg == "" {
		cleanMsg = fmt.Sprintf("EventID=%d Provider=%s", ev.Id, ev.Provider)
	}
	msg := fmt.Sprintf("[%s][ID:%d][%s] %s", ch, ev.Id, ev.Provider, cleanMsg)

	ts := time.Now().UTC().Format(time.RFC3339)
	if ev.TimeCreated != "" {
		if t, err := time.Parse(psTimeLayout, ev.TimeCreated); err == nil {
			ts = t.UTC().Format(time.RFC3339Nano)
		} else if t, err := time.Parse(time.RFC3339Nano, ev.TimeCreated); err == nil {
			ts = t.UTC().Format(time.RFC3339Nano)
		}
	}

	if f.cfg.Format == "rfc3164" {
		bsdTime := time.Now().Format("Jan _2 15:04:05")
		return fmt.Sprintf("<%d>%s %s %s: %s\n", pri, bsdTime, f.cfg.Hostname, f.cfg.AppName, msg)
	}
	// RFC5424: <PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG，不插入 BOM
	return fmt.Sprintf("<%d>1 %s %s %s - - - %s\n", pri, ts, f.cfg.Hostname, f.cfg.AppName, msg)
}

// sendBatch 建立一次连接发送多条消息，显著降低 TCP/TLS 下的连接开销。
// 返回成功发送条数与首个错误；网络中断时未送达部分交给 spool 补发。
func (f *Forwarder) sendBatch(payloads []string) (int, error) {
	if len(payloads) == 0 {
		return 0, nil
	}
	addr := net.JoinHostPort(f.cfg.Server, strconv.Itoa(f.cfg.Port))
	timeout := time.Duration(f.cfg.ConnectTimeoutSec) * time.Second

	var conn net.Conn
	var err error
	switch f.cfg.Protocol {
	case "udp":
		conn, err = net.DialTimeout("udp", addr, timeout)
	case "tcp":
		conn, err = net.DialTimeout("tcp", addr, timeout)
	case "tls":
		dialer := &net.Dialer{Timeout: timeout}
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			InsecureSkipVerify: f.cfg.TLSInsecureSkipVerify,
		})
	default:
		return 0, fmt.Errorf("unsupported protocol: %s", f.cfg.Protocol)
	}
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	sent := 0
	for _, payload := range payloads {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := io.WriteString(conn, payload); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

func (f *Forwarder) sendSyslog(payload string) error {
	_, err := f.sendBatch([]string{payload})
	return err
}

func (f *Forwarder) spoolPath() string {
	return resolvePath(f.baseDir, filepath.Join(f.cfg.SpoolDir, "pending.jsonl"))
}

// appendSpool 把未能送达的消息持久化到磁盘，避免断点推进造成日志丢失。
func (f *Forwarder) appendSpool(payloads []string) error {
	if !f.cfg.Reliable || len(payloads) == 0 {
		return nil
	}
	p := f.spoolPath()
	if info, err := os.Stat(p); err == nil && info.Size() > int64(f.cfg.MaxSpoolMB)*1024*1024 {
		return fmt.Errorf("spool exceeded %d MB; logs would be lost if state advanced", f.cfg.MaxSpoolMB)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	fh, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	defer fh.Close()
	for _, payload := range payloads {
		b, err := json.Marshal(payload)
		if err != nil {
			continue
		}
		if _, err := fh.Write(append(b, '\n')); err != nil {
			return err
		}
	}
	return nil
}

// flushSpool 在每轮采集前优先补发历史上未送达的消息。
func (f *Forwarder) flushSpool() {
	if !f.cfg.Reliable {
		return
	}
	p := f.spoolPath()
	b, err := os.ReadFile(p)
	if err != nil || len(b) == 0 {
		return
	}
	lines := make([]string, 0)
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	remaining := make([]string, 0)
	for i, line := range lines {
		var payload string
		if err := json.Unmarshal([]byte(line), &payload); err != nil {
			continue // 坏行直接丢弃，不阻塞后续补发
		}
		if err := f.sendSyslog(payload); err != nil {
			// 目标不可达：把从失败点起的全部消息原样保留，绝不能只留当前一条，
			// 否则后续所有积压日志都会被重写队列时抹掉。
			remaining = append(remaining, lines[i:]...)
			break
		}
		f.logf("INFO", "spool backlog delivered")
	}
	tmp := p + ".tmp"
	var buf bytes.Buffer
	for _, l := range remaining {
		buf.WriteString(l + "\n")
	}
	if err := os.WriteFile(tmp, buf.Bytes(), 0644); err == nil {
		_ = os.Rename(tmp, p)
	}
}

// psFetchScript 使用 PowerShell 2.0 即可运行的语法：不依赖 ConvertTo-Json、
// PSCustomObject、-Compress、-Depth 或 ToString('o')，因此 Win7 / Server 2008
// 默认环境以及 Server 2003(装 PS2.0) 均可执行。参数通过环境变量传递，避免注入。
func psFetchScript() string {
	return `
$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
$RS = [string][char]30
$CR = [string][char]13
$LF = [string][char]10
$since = $env:WL2S_SINCE
$log = $env:WL2S_CHANNEL
$max = [int]$env:WL2S_MAX
$mode = $env:WL2S_MODE
$rows = New-Object System.Collections.ArrayList

function Add-Row([string]$ts, [string]$id, [string]$lvl, [string]$prov, [string]$msg) {
  if ($null -eq $msg) { $msg = '' }
  if ($null -eq $prov) { $prov = '' }
  $msg = $msg.Replace($CR, ' ').Replace($LF, ' ').Replace($RS, ' ')
  $prov = $prov.Replace($CR, ' ').Replace($LF, ' ').Replace($RS, ' ')
  [void]$rows.Add(($ts + $RS + $id + $RS + $lvl + $RS + $prov + $RS + $msg))
}

if ($mode -ne 'classic' -and (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) {
  try {
    $t = [DateTimeOffset]::Parse($since).LocalDateTime
    $evs = Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $t } -MaxEvents $max -ErrorAction Stop
    foreach ($e in $evs) {
      $lvl = 4
      if ($e.Level) { $lvl = [int]$e.Level }
      Add-Row $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ') ([string][int]$e.Id) ([string]$lvl) ([string]$e.ProviderName) ([string]$e.Message)
    }
  } catch {}
}

if ($rows.Count -eq 0 -and $mode -ne 'modern') {
  try {
    $t = [DateTimeOffset]::Parse($since).LocalDateTime
    $evs = Get-EventLog -LogName $log -After $t -Newest $max -ErrorAction Stop
    foreach ($e in $evs) {
      $lvl = 4
      switch ([string]$e.EntryType) {
        'Error'        { $lvl = 2 }
        'FailureAudit' { $lvl = 2 }
        'Warning'      { $lvl = 3 }
        default        { $lvl = 4 }
      }
      Add-Row $e.TimeGenerated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ') ([string]([int]$e.EventID -band 0xFFFF)) ([string]$lvl) ([string]$e.Source) ([string]$e.Message)
    }
  } catch {}
}

foreach ($r in $rows) { [Console]::Out.WriteLine($r) }
`
}

func parsePSRows(out []byte) ([]WinEvent, error) {
	s := strings.TrimPrefix(string(out), "\ufeff")
	list := make([]WinEvent, 0)
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.Split(line, psFieldSep)
		if len(parts) < 5 {
			continue
		}
		id, _ := strconv.Atoi(parts[1])
		lvl, _ := strconv.Atoi(parts[2])
		list = append(list, WinEvent{
			TimeCreated: parts[0],
			Id:          id,
			Level:       lvl,
			Provider:    parts[3],
			Message:     strings.Join(parts[4:], psFieldSep),
		})
	}
	return list, nil
}

func (f *Forwarder) fetchEvents(channel, sinceRFC3339 string) ([]WinEvent, string, error) {
	since := time.Now().Add(-time.Minute)
	if sinceRFC3339 != "" {
		if t, err := time.Parse(time.RFC3339Nano, sinceRFC3339); err == nil {
			since = t
		}
	}

	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psFetchScript())
	cmd.Env = append(os.Environ(),
		"WL2S_SINCE="+since.UTC().Format(time.RFC3339Nano),
		"WL2S_CHANNEL="+channel,
		"WL2S_MAX="+strconv.Itoa(f.cfg.MaxEventsPerPoll),
		"WL2S_MODE="+f.cfg.LegacyMode,
	)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// 即使 PowerShell 返回非零，只要拿到了有效记录就继续处理
		if list, pe := parsePSRows(out.Bytes()); pe == nil && len(list) > 0 {
			return f.filterEvents(list, since)
		}
		errText := strings.TrimSpace(stderr.String())
		if errText == "" {
			errText = strings.TrimSpace(out.String())
		}
		if errText != "" {
			return nil, sinceRFC3339, fmt.Errorf("%v: %s", err, errText)
		}
		return nil, sinceRFC3339, err
	}

	list, err := parsePSRows(out.Bytes())
	if err != nil {
		return nil, sinceRFC3339, err
	}
	return f.filterEvents(list, since)
}

func (f *Forwarder) filterEvents(list []WinEvent, since time.Time) ([]WinEvent, string, error) {
	maxTime := since
	filtered := make([]WinEvent, 0, len(list))
	for _, ev := range list {
		t, ok := parseEventTime(ev.TimeCreated)
		if !ok {
			continue
		}
		if t.After(maxTime) {
			maxTime = t
		}
		if !t.After(since) {
			continue
		}
		if f.isExcluded(ev.Id) {
			continue
		}
		if f.cfg.MinLevel > 0 && ev.Level > f.cfg.MinLevel {
			continue
		}
		ev.TimeCreated = t.UTC().Format(time.RFC3339Nano)
		filtered = append(filtered, ev)
	}
	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].TimeCreated < filtered[j].TimeCreated
	})
	nextTime := maxTime.UTC().Format(time.RFC3339Nano)
	return filtered, nextTime, nil
}

func parseEventTime(s string) (time.Time, bool) {
	if t, err := time.Parse(psTimeLayout, s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func (f *Forwarder) runLoop(stop <-chan struct{}) {
	f.loadState()
	ticker := time.NewTicker(time.Duration(f.cfg.PollIntervalSec) * time.Second)
	defer ticker.Stop()

	f.logf("INFO", fmt.Sprintf("started -> %s://%s:%d (%s, mode=%s, reliable=%v, channels=%v)",
		f.cfg.Protocol, f.cfg.Server, f.cfg.Port, f.cfg.Format, f.cfg.LegacyMode, f.cfg.Reliable, f.cfg.Channels))

	for {
		f.flushSpool()
		for _, ch := range f.cfg.Channels {
			since := f.state.LastTime[ch]
			events, nextTime, err := f.fetchEvents(ch, since)
			if err != nil {
				f.logf("WARN", fmt.Sprintf("fetch %s failed: %v", ch, err))
				continue
			}

			payloads := make([]string, 0, len(events))
			for _, ev := range events {
				payloads = append(payloads, f.buildSyslogMsg(ch, ev))
			}
			sent, err := f.sendBatch(payloads)
			if sent < len(payloads) {
				failed := payloads[sent:]
				if err != nil {
					f.logf("ERROR", fmt.Sprintf("send %d/%d failed: %v", len(failed), len(payloads), err))
				}
				if spErr := f.appendSpool(failed); spErr != nil {
					// 落盘失败则绝不推进断点，下一轮原样重采
					f.logf("ERROR", fmt.Sprintf("spool failed (%v), state not advanced for %s", spErr, ch))
					continue
				}
				f.logf("WARN", fmt.Sprintf("channel=%s queued=%d for retry", ch, len(failed)))
			}
			if nextTime != since {
				f.state.LastTime[ch] = nextTime
				f.saveState()
			}
			if sent > 0 {
				f.logf("INFO", fmt.Sprintf("channel=%s sent=%d", ch, sent))
			}
		}

		select {
		case <-stop:
			f.logf("INFO", "stopping")
			return
		case <-ticker.C:
		}
	}
}

type winService struct {
	fwd *Forwarder
}

func (s *winService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	go func() {
		s.fwd.runLoop(stopCh)
		close(doneCh)
	}()
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

loop:
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			close(stopCh)
			<-doneCh
			break loop
		}
	}
	return false, 0
}

func installService(cfgPath string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err == nil {
		s.Close()
		return errors.New("service already exists")
	}

	s, err = m.CreateService(serviceName, exe, mgr.Config{
		DisplayName:  "Windows EventLog to Syslog Forwarder",
		Description:  "Collects Windows Security/System/Application event logs and forwards them to a syslog server for compliance auditing.",
		StartType:    mgr.StartAutomatic,
		Dependencies: []string{"EventLog"}, // 依赖事件日志服务，避免开机时序问题
	}, "-config", cfgPath)
	if err != nil {
		return err
	}
	defer s.Close()
	return nil
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	_ = controlService("stop")
	return s.Delete()
}

// waitServiceStopped 轮询等待服务进入 Stopped，最多约 10 秒；
// 服务已停止后返回 nil，超时返回明确错误。
func waitServiceStopped(s *mgr.Service) error {
	for i := 0; i < 50; i++ {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == svc.Stopped {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("timeout waiting for service to stop")
}

func controlService(action string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()

	switch action {
	case "start":
		// 幂等：已在运行则直接成功，避免停止未完成时误报"实例已在运行"
		if st, e := s.Query(); e == nil && st.State == svc.Running {
			return nil
		}
		return s.Start()
	case "stop":
		if _, err := s.Control(svc.Stop); err != nil {
			return err
		}
		// Control 返回时服务通常还处于 StopPending，必须等真正 Stopped，
		// 否则紧接着 start 会报 "An instance of the service is already running"
		return waitServiceStopped(s)
	case "restart":
		if _, err := s.Control(svc.Stop); err != nil {
			return err
		}
		if err := waitServiceStopped(s); err != nil {
			return err
		}
		return s.Start()
	case "status":
		st, err := s.Query()
		if err != nil {
			return err
		}
		fmt.Printf("State: %v\n", st.State)
		return nil
	default:
		return fmt.Errorf("unknown action: %s", action)
	}
}

func main() {
	base := exeDir()
	defaultCfg := filepath.Join(base, "config.json")

	cfgPath := flag.String("config", defaultCfg, "config.json path")
	action := flag.String("service", "", "install | uninstall | start | stop | restart | status")
	testSend := flag.Bool("test", false, "send one test syslog message and exit")
	flag.Parse()

	cfg, err := loadConfig(*cfgPath)
	if err != nil && *action != "uninstall" {
		if errors.Is(err, os.ErrNotExist) && *action == "" {
			b, _ := json.MarshalIndent(defaultConfig(), "", "  ")
			_ = os.WriteFile(*cfgPath, b, 0644)
			cfg = defaultConfig()
		} else {
			fmt.Fprintf(os.Stderr, "config error: %v\n", err)
			os.Exit(1)
		}
	}

	logPath := resolvePath(base, cfg.LogFile)
	lf, _ := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	fwd := &Forwarder{cfg: cfg, logger: lf, baseDir: base}
	defer func() {
		if lf != nil {
			_ = lf.Close()
		}
	}()

	if *action != "" {
		switch *action {
		case "install":
			err = installService(*cfgPath)
		case "uninstall":
			err = uninstallService()
		case "start", "stop", "restart", "status":
			err = controlService(*action)
		default:
			err = fmt.Errorf("invalid -service: %s", *action)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "service %s error: %v\n", *action, err)
			os.Exit(1)
		}
		fmt.Printf("service %s ok\n", *action)
		return
	}

	if *testSend {
		msg := fwd.buildSyslogMsg("Test", WinEvent{
			TimeCreated: time.Now().UTC().Format(psTimeLayout),
			Id:          9999,
			Level:       4,
			Provider:    "winlog2syslog",
			Message:     "test syslog message from windows",
		})
		if err := fwd.sendSyslog(msg); err != nil {
			fmt.Fprintf(os.Stderr, "test send failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("test syslog sent ok")
		return
	}

	isSvc, err := svc.IsWindowsService()
	if err == nil && isSvc {
		err = svc.Run(serviceName, &winService{fwd: fwd})
		if err != nil {
			fwd.logf("ERROR", fmt.Sprintf("svc.Run failed: %v", err))
		}
		return
	}

	stopCh := make(chan struct{})
	go func() {
		sc := bufio.NewReader(io.NopCloser(os.Stdin))
		_, _ = sc.ReadString('\n')
		close(stopCh)
	}()
	fwd.runLoop(stopCh)
}
