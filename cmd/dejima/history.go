// Offline history shows inspection results and links to verified local copies.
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
	fmt.Fprintln(w, "dejima  DATE              TYPE    BYTES  STATE  DURATION  REASON  ID  SHA256  KIND  AV  ADDITIONAL  UNCHECKED  RELEASE_AT_COLLECTION  EXPLANATION  DELIVERY")
	for _, e := range slices.Backward(rows) {
		fmt.Fprintf(w, "%s  %s  %d  %s  %s  %s  %s  %s  %s  %s  %s  %s  %s  %s  %s\n", e.Date(), e.Ext, e.Size, e.State, e.Duration(), e.Detail, e.ID, e.Hash, e.Kind(), e.Antivirus(), e.Additional(), e.Unchecked(), e.Release(), e.Explanation(), e.DeliveryText())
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
	"UNSUPPORTED_FORMAT", "ファイルの形式や構造を確認できません",
	"UNEXPECTED_ARTIFACT_TYPE", "指定した形式と中身が一致しません",
	"EXPECTED_TYPE_REQUIRED", "形式の指定なし（取り出し不可）",
	"INVALID_JSON", "JSONの書式に誤りがあるか、項目名が重複しています",
	"ENCRYPTED_PDF", "PDFが暗号化されているため、内容を確認できません",
	"PDF_STRUCTURE_UNVERIFIED", "PDFの内部構造を最後まで確認できません",
	"PDF_ACTIVE_CONTENT", "PDFに自動処理や入力フォームなどがあるため、取り出せません",
	"PDF_ATTACHMENTS", "添付ファイルなどを含むPDFは取り出せません",
	"SCAN_ONLY_FORMAT", "この形式はウイルス検査の対象ですが、取り出しには対応していません",
	"ENCRYPTED_ARCHIVE", "暗号化された部分は検査できません",
	"ARCHIVE_CORRUPT", "圧縮ファイルが壊れているため中身の検査が不完全です",
	"ARCHIVE_PROFILE_UNSUPPORTED", "圧縮ファイルの構造や圧縮方式に対応していません",
	"ARCHIVE_ENTRY_TYPE_CONFLICT", "圧縮ファイル内に種類を確認できない項目があります",
	"ARCHIVE_SPECIAL_ENTRY", "リンクなどの特殊な項目は展開しません",
	"UNSAFE_ARCHIVE_PATH", "圧縮ファイルに危険なパスが含まれています",
	"ARCHIVE_NAME_COLLISION", "圧縮ファイル内で名前が重複しています",
	"ARCHIVE_PATH_TYPE_CONFLICT", "圧縮ファイル内でファイルとフォルダの名前が重複しています",
	"SCANNER_ERROR", "ウイルス検査を完了できませんでした",
	"SCAN_TIMEOUT", "検査の制限時間を超えました",
	"DATABASE_STALE", "ウイルス定義の更新が必要です",
	"UPDATE_COOLDOWN", "次にウイルス定義を更新できる時刻まで待つ必要があります",
	"RESOURCE_MONITOR_FAILED", "保存容量やメモリの使用状況を確認できません",
	"VM_START_FAILED", "検査用の仮想マシンを起動できませんでした",
	"VM_STOP_FAILED", "検査用の仮想マシンの停止を確認できませんでした",
	"INTERRUPTED", "検査が中断されました",
	"REPORT_VALIDATION_FAILED", "検査結果を確認できませんでした",
	"INPUT_MISMATCH", "記録したファイルと検査対象が一致しません",
	"INPUT_HASH_MISMATCH", "ファイルの内容が検査前の記録と一致しません",
	"COPY_MISSING", "検査用のコピーが見つかりません",
	"WORKSPACE_IO_ERROR", "検査用ファイルを読み書きできません",
	"ACTIVE_CONTENT_REQUIRES_REVIEW", "マクロなどの動作を伴う内容は確認が必要です",
	"DOCX_FIELD_REQUIRES_REVIEW", "文書のフィールド機能は確認が必要です",
	"XLSX_FORMULA_OR_CONNECTION", "数式や接続を含む表は確認が必要です",
	"MALWARE_DETECTED", "マルウェアを検出しました",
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
	detail := e.Detail
	if e.Inspection.Scope.StructureComplete {
		detail = strings.ReplaceAll(detail, "UNSUPPORTED_FORMAT", "拡張子か申告された形式が取り出しの条件に合いません")
	}
	return explanations.Replace(strings.TrimPrefix(detail, "INCOMPLETE_REQUIRED_CHECKS, "))
}

// Report detections and incomplete scans separately from the release verdict.
func (e entry) Antivirus() string {
	a := e.Inspection
	switch {
	case e.Finished == 0:
		return "判定待ち"
	case e.State == "SKIPPED" || a.Process == "not_started":
		return "未実施"
	case a.Result == "detected":
		if a.Scope.OriginalResult == "detected" {
			return "原本で検出"
		}
		return "検出あり"
	case a.Process == "failed":
		return "検査失敗"
	case a.Process == "timed_out":
		return "時間切れ"
	case a.Process == "":
		return "未記録"
	case a.Process == "completed" && a.Result == "clean" && a.Scope.OriginalResult == "clean":
		return "検査した範囲で検出なし"
	case a.Process == "completed" && (a.Scope.OriginalResult == "clean" || a.Scope.OriginalResult == "hold"):
		return "原本を検査しましたが、全体は判定できません"
	default:
		return "判定不能"
	}
}

// Describe the verified structure and the files inspected inside it.
func (e entry) Additional() string {
	s := e.Inspection.Scope
	if s.Format == "" {
		if e.Finished != 0 && e.State != "SKIPPED" && e.Inspection.Process == "" {
			return "未記録"
		}
		return "—"
	}
	format := strings.ToUpper(s.Format)
	if s.Format == "unknown" {
		format = "形式不明"
	} else if s.Format == "txt" {
		format = "テキスト"
	}
	if s.StructureComplete {
		format += "の構造を確認"
	} else if s.Format != "unknown" {
		format += "の構造は未確認"
	}
	if s.ExtractedFiles > 0 {
		format += fmt.Sprintf("、展開分のウイルス検査 %d/%d 件", s.CheckedFiles, s.ExtractedFiles)
	}
	if s.PDFBookmarksRecounted {
		format += "。PDFのしおりの件数が未記入か0のため、数え直しました"
	}
	if s.PDFBookmarksForwardOnly {
		format += "。一部のしおりは前の項目や親の項目に戻れない可能性があります"
	}
	if s.PDFLegacyTabs {
		format += "。PDFのバージョンが古いため、Tabキーの移動順を個別に確認しました"
	}
	if s.PDFImageSizeVerified {
		format += "。展開すると100倍を超えるPDF内の画像は、寸法とデータ量が一致し、合計1 MiB以内でした"
	}
	if s.PDFJavaScriptAction {
		format += "。PDFにJavaScriptの実行設定があります。検査中にコードは実行していません"
	}
	return format
}

// Identify gaps in the original, extracted files and structural checks.
func (e entry) Unchecked() string {
	if e.Finished == 0 {
		return "判定待ち"
	}
	if e.Inspection.Process == "" && e.State != "SKIPPED" {
		return "未記録"
	}
	var gaps []string
	s := e.Inspection.Scope
	if e.State == "SKIPPED" || e.Inspection.Process == "not_started" {
		gaps = append(gaps, "原本のウイルス検査")
	} else if s.OriginalResult != "clean" && s.OriginalResult != "detected" {
		gaps = append(gaps, "原本のウイルス判定")
	}
	if s.CheckedFiles < s.ExtractedFiles {
		gaps = append(gaps, fmt.Sprintf("展開分のウイルス判定 %d 件", s.ExtractedFiles-s.CheckedFiles))
	}
	if s.UnreadEntries > 0 {
		gaps = append(gaps, fmt.Sprintf("未展開 %d 件", s.UnreadEntries))
	}
	if !s.StructureComplete {
		gaps = append(gaps, "形式・内部構造")
	}
	if len(gaps) == 0 {
		return "—"
	}
	return strings.Join(gaps, "、")
}

// Show release eligibility at inspection or after a verified save.
func (e entry) Release() string {
	if e.Finished == 0 {
		return "判定待ち"
	}
	if e.State != "PASS" {
		return "不可"
	}
	if e.Inspection.Process == "" {
		return "未記録"
	}
	if e.Inspection.Eligible {
		return "可"
	}
	if e.Output != "" {
		return "可（保存時に確認）"
	}
	switch e.Inspection.ReleaseReason {
	case "INCOMPLETE_REQUIRED_CHECKS":
		return "不可（取り出しの条件を確認できません）"
	case "QUOTA_EXCEEDED":
		return "不可（取り出しに必要な空き容量が足りません）"
	case "UPDATE_CLOCK_UNCERTAIN":
		return "不可（時刻の確認待ち）"
	case "REVALIDATION_REQUIRED":
		return "不可（再検査が必要です）"
	case "INPUT_MISSING":
		return "不可（原本を利用できません）"
	}
	return "不可"
}

// Distinguish pending saves, verified files and missing outputs.
func (e entry) DeliveryText() string {
	switch e.Delivery {
	case "PENDING":
		return "保存中"
	case "RETRY":
		return "次回の自動処理で保存状況を再確認します"
	case "READY":
		return e.Output
	case "CHANGED":
		return "移動・変更などで保存先を確認できません"
	case "FAILED":
		return "保存を確認できません。再検査が必要です"
	}
	if !e.Probe && e.State == "PASS" {
		return "自動保存の記録なし"
	}
	return ""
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
	// Only the collector updates the cache. Offline viewers never write verification results.
	for _, e := range rows {
		if e.refreshedStamp != "" {
			if _, err = t.db.Exec("UPDATE deliveries SET stamp=? WHERE id=? AND stamp=?", e.refreshedStamp, e.ID, e.storedStamp); err != nil {
				return err
			}
		}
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
