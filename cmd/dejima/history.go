// Offline history contains observations only, with no paths or download URLs.
package main

import (
	"bufio"
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// history prints the queue even when the verification service is down.
func (t trial) history(out io.Writer) error {
	rows, err := t.entries(false)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	fmt.Fprintln(w, "dejima  DATE              TYPE    BYTES  STATE  DURATION  REASON  ID  SHA256  KIND")
	for _, e := range slices.Backward(rows) {
		fmt.Fprintf(w, "%s  %s  %d  %s  %s  %s  %s  %s  %s\n", e.Date(), e.Ext, e.Size, e.State, e.Duration(), e.Detail, e.ID, e.Hash, e.Kind())
	}
	return w.Flush()
}

// Kind distinguishes daily checks from downloads in the history.
func (e entry) Kind() string {
	if e.Probe {
		return "自動確認"
	}
	return "ダウンロード"
}

// midnight uses the same local date for scheduling and missed-day checks.
func midnight(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
}

type summary struct {
	Total, Passed, Held, Blocked, Failed, Skipped, Pending int
	Checks, Successful, Waiting                            int
	LastSuccess                                            string
	Reasons                                                map[string]int
	Missing                                                []string
}

var explanations = strings.NewReplacer(
	"UNSUPPORTED_FORMAT", "対応範囲外の形式",
	"INCOMPLETE_REQUIRED_CHECKS", "必須検査が未完了",
	"LIMIT_EXCEEDED", "検査の上限を超えています",
	"QUEUE_FULL", "検査待ちの枠が埋まっています",
	"SERVICE_UNAVAILABLE", "検査サービスに接続できません",
	"RESOURCE_BUSY", "検査サービスの空き待ち",
	"VM_SLOT_BUSY", "仮想マシンが空き次第、自動で検査を始めます",
	"RECOVERY_REQUIRED", "検査を再開するには復旧時の照合が必要です",
	"DEFINITION_UPDATE", "ウイルス定義の更新待ち",
	"QUOTA_EXCEEDED", "検査用の保存容量が不足しています",
	"INTAKE_TIMEOUT", "24時間以内に検査を受け付けられませんでした",
)

// Explanation distinguishes the copy size limit from limits reached during inspection.
func (e entry) Explanation() string {
	if e.State == "SKIPPED" && e.Detail == "LIMIT_EXCEEDED" {
		return "ファイルのサイズが上限を超えています"
	}
	return explanations.Replace(e.Detail)
}

// summarize counts recent submissions and flags older jobs that stalled or finished this week.
func summarize(rows []entry, now time.Time) summary {
	s := summary{LastSuccess: "なし", Reasons: map[string]int{}}
	since := now.AddDate(0, 0, -7).Unix()
	today := midnight(now)
	first := today
	days := map[time.Time]bool{}
	var last int64
	for _, e := range rows {
		if e.Finished == 0 && now.Unix()-e.Created >= 3600 {
			s.Waiting++
		}
		if e.Probe {
			day := midnight(time.Unix(e.Created, 0))
			days[day] = true
			if day.Before(first) {
				first = day
			}
			if e.State == "PASS" && e.Finished > last {
				last = e.Finished
				s.LastSuccess = time.Unix(last, 0).Format("2006-01-02 15:04")
			}
		}
		if e.State != "PASS" && (e.Created >= since || e.Finished >= since) {
			reason := strings.TrimSpace(e.Kind() + " · " + e.Status() + " " + e.Explanation())
			if e.Created < since {
				reason = "7日より前に受付・直近7日間に判定　" + reason
			}
			s.Reasons[reason]++
		}
		if e.Created < since {
			continue
		}
		if e.Probe {
			s.Checks++
			if e.State == "PASS" {
				s.Successful++
			}
		} else {
			s.Total++
			switch e.State {
			case "PASS":
				s.Passed++
			case "HOLD":
				s.Held++
			case "BLOCK":
				s.Blocked++
			case "FAILED", "CANCELLED":
				s.Failed++
			case "SKIPPED":
				s.Skipped++
			default:
				s.Pending++
			}
		}
	}
	for d := today.AddDate(0, 0, -6); !d.After(today); d = d.AddDate(0, 0, 1) {
		if !d.Before(first) && !days[d] {
			s.Missing = append(s.Missing, d.Format(time.DateOnly))
		}
	}
	return s
}

// weekly reads the live queue independently of the scheduled collector.
func (t trial) weekly(out io.Writer) error {
	rows, err := t.entries(false)
	if err != nil {
		return err
	}
	now := time.Now()
	s := summarize(rows, now)
	w := bufio.NewWriter(out)
	if info, err := os.Stat(filepath.Join(t.dir, "dejima.html")); err != nil || now.Sub(info.ModTime()) >= 30*time.Minute {
		fmt.Fprintln(w, "集計画面の更新を確認できません。自動処理の稼働状況を確認してください。")
	}
	fmt.Fprintf(w, "直近7日間の集計　ダウンロード %d 件\n", s.Total)
	fmt.Fprintf(w, "合格 %d　保留 %d　遮断 %d　失敗・中止 %d　未検査 %d　処理中 %d\n", s.Passed, s.Held, s.Blocked, s.Failed, s.Skipped, s.Pending)
	fmt.Fprintf(w, "自動確認　合格 %d / %d 件　最終合格 %s\n", s.Successful, s.Checks, s.LastSuccess)
	if len(s.Missing) > 0 {
		fmt.Fprintln(w, "自動確認の記録がない日", strings.Join(s.Missing, "、"))
	}
	fmt.Fprintf(w, "1時間以上待っているファイル %d 件\n", s.Waiting)
	for _, reason := range slices.Sorted(maps.Keys(s.Reasons)) {
		fmt.Fprintf(w, "%d 件　%s\n", s.Reasons[reason], reason)
	}
	return w.Flush()
}

// Date formats the local time of the original submission.
func (e entry) Date() string { return time.Unix(e.Created, 0).Format("2006-01-02 15:04") }

// Duration includes any time the download spent queued.
func (e entry) Duration() string {
	if e.Finished == 0 {
		return "—"
	}
	return (time.Duration(max(0, e.Finished-e.Created)) * time.Second).String()
}

// Status groups intermediate broker phases without conflating holds and rejections.
func (e entry) Status() string {
	switch e.State {
	case "PASS":
		return "合格（規定検査）"
	case "HOLD":
		return "保留"
	case "BLOCK":
		return "遮断"
	case "FAILED":
		return "失敗"
	case "CANCELLED":
		return "中止"
	case "SKIPPED":
		return "未検査"
	default:
		return "処理中"
	}
}

//go:embed history.html
var reportPage string

// report renders a local, script-free snapshot for the user.
func (t trial) report() error {
	rows, err := t.entries(false)
	if err != nil {
		return err
	}
	slices.Reverse(rows)
	var data bytes.Buffer
	page, err := template.New("history").Parse(reportPage)
	if err != nil {
		return err
	}
	path := filepath.Join(t.dir, "dejima.html")
	temp := path + ".tmp"
	// Only the collector holds the directory lock, so a leftover file is stale.
	if err = os.Remove(temp); err != nil && !os.IsNotExist(err) {
		return err
	}
	now := time.Now()
	view := struct {
		Rows    []entry
		Updated string
		summary
	}{rows, "", summarize(rows, now)}
	// Avoid rewriting the entire history every minute when only the clock changed.
	if info, err := os.Stat(path); err == nil && now.Sub(info.ModTime()) < 15*time.Minute {
		view.Updated = info.ModTime().Format("2006-01-02 15:04")
		if err = page.Execute(&data, view); err != nil {
			return err
		}
		if prev, err := os.ReadFile(path); err == nil && bytes.Equal(prev, data.Bytes()) {
			return nil
		}
		data.Reset()
	}
	view.Updated = now.Format("2006-01-02 15:04")
	if err = page.Execute(&data, view); err != nil {
		return err
	}
	temporary, err := os.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(temp)
	_, err = data.WriteTo(temporary)
	closeErr := temporary.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(temp, path)
}
