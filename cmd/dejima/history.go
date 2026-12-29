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

	"filegate.local/filegate/internal/broker"
)

// history prints the queue even when the verification service is down.
func (t trial) history(out io.Writer) error {
	rows, err := t.entries(false, 0)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	fmt.Fprintln(w, "dejima  DATE              TYPE    BYTES  STATE  DURATION  REASON  ID  SHA256  KIND  AV  ADDITIONAL  UNCHECKED  RELEASE_AT_COLLECTION  EXPLANATION  DELIVERY  EVIDENCE")
	for _, e := range slices.Backward(rows) {
		fmt.Fprintf(w, "%s  %s  %d  %s  %s  %s  %s  %s  %s  %s  %s  %s  %s  %s  %s  %s\n", e.Date(), e.Ext, e.Size, e.State, e.Duration(), e.Detail, e.ID, e.Hash, e.Kind(), e.Antivirus(), e.Additional(), e.Unchecked(), e.Release(), e.Explanation(), e.DeliveryText(), e.Evidence())
	}
	return w.Flush()
}

// Kind distinguishes daily checks from downloads in the history.
func (e entry) Kind() string {
	if e.LegacyProbe {
		return "旧版の自動確認"
	}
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
	Total, Passed, Held, Blocked, Failed, Skipped, Pending             int
	Detected, ScanFailed, NotStarted, Unknown, Inconclusive, Clean     int
	StructureMissing, StructureUnknown, StopFailed, Retried, Delivered int
	Checks, Successful, Waiting                                        int
	LegacyChecks, LegacyPassed                                         int
	LastSuccess                                                        string
	Reasons                                                            map[string]int
	Missing                                                            []string
}

var explanationLabels = map[string]string{
	"UNSUPPORTED_FORMAT":             "ファイルの形式や構造を確認できません",
	"UNEXPECTED_ARTIFACT_TYPE":       "指定した形式と中身が一致しません",
	"EXPECTED_TYPE_REQUIRED":         "形式の指定なし（取り出し不可）",
	"INVALID_JSON":                   "JSONの書式に誤りがあるか、項目名が重複しています",
	"ENCRYPTED_PDF":                  "PDFが暗号化されているため、内容を確認できません",
	"PDF_STRUCTURE_UNVERIFIED":       "PDFの内部構造を最後まで確認できません",
	"PDF_ACTIVE_CONTENT":             "PDFに自動処理や入力フォームなどがあるため、取り出せません",
	"PDF_ATTACHMENTS":                "添付ファイルなどを含むPDFは取り出せません",
	"SCAN_ONLY_FORMAT":               "この形式はウイルス検査の対象ですが、取り出しには対応していません",
	"ENCRYPTED_ARCHIVE":              "暗号化された部分は検査できません",
	"ARCHIVE_CORRUPT":                "圧縮ファイルが壊れているため中身の検査が不完全です",
	"ARCHIVE_PROFILE_UNSUPPORTED":    "圧縮ファイルの構造や圧縮方式に対応していません",
	"ARCHIVE_ENTRY_TYPE_CONFLICT":    "圧縮ファイル内に種類を確認できない項目があります",
	"ARCHIVE_SPECIAL_ENTRY":          "リンクなどの特殊な項目は展開しません",
	"UNSAFE_ARCHIVE_PATH":            "圧縮ファイルに危険なパスが含まれています",
	"ARCHIVE_NAME_COLLISION":         "圧縮ファイル内で名前が重複しています",
	"ARCHIVE_PATH_TYPE_CONFLICT":     "圧縮ファイル内でファイルとフォルダの名前が重複しています",
	"BROKEN_MEDIA":                   "画像などのデータに破損の兆候があります",
	"HEURISTIC_ALERT":                "不審な特徴が見つかり、ウイルスの有無を判定できません",
	"AV_TIME_LIMIT":                  "ファイルごとのウイルス検査の制限時間に達しました",
	"AV_RECURSION_LIMIT":             "ウイルス検査で開ける入れ子の深さを超えました",
	"AV_LIMIT_REACHED":               "ウイルス検査の処理上限に達しました",
	"DEFINITION_VERSION_UNAVAILABLE": "使用したウイルス定義の版を確認できません",
	"SCANNER_ERROR":                  "ウイルス検査を完了できませんでした",
	"SCAN_TIMEOUT":                   "検査の制限時間を超えました",
	"DATABASE_STALE":                 "ウイルス定義の更新が必要です",
	"UPDATE_COOLDOWN":                "次にウイルス定義を更新できる時刻まで待つ必要があります",
	"UPDATE_STATE_UNKNOWN":           "ウイルス定義の更新状態を確認できません",
	"UPDATE_QEMU_UNAVAILABLE":        "ウイルス定義の更新用仮想マシンを利用できません",
	"RESOURCE_MONITOR_FAILED":        "保存容量やメモリの使用状況を確認できません",
	"HOST_RESOURCE_PRESSURE":         "端末のメモリや空き容量が不足しています",
	"DISK_PRESSURE":                  "保存容量の不足により処理できません",
	"STORE_UNAVAILABLE":              "検査記録のデータベースを利用できません",
	"SERVICE_STOPPING":               "検査サービスが停止処理中です",
	"VM_START_FAILED":                "検査用の仮想マシンを起動できませんでした",
	"VM_STOP_FAILED":                 "検査用の仮想マシンの停止を確認できませんでした",
	"SLOT_ACQUISITION_FAILED":        "仮想マシンの利用枠を確保できませんでした",
	"NATIVE_IPC_UNAVAILABLE":         "仮想マシンの監視プロセスに接続できませんでした",
	"EXIT_UNCONFIRMED":               "仮想マシンの終了を確認できませんでした",
	"IDENTITY_UNCONFIRMED":           "終了したプロセスの同一性を確認できませんでした",
	"CLEANUP_UNCONFIRMED":            "作業領域の解放を確認できませんでした",
	"SLOT_UNCONFIRMED":               "仮想マシンの利用枠の解放を確認できませんでした",
	"INVALID_STOP_EVIDENCE":          "停止の記録を確認できませんでした",
	"RUNNER_STOP_TIMEOUT":            "仮想マシンの終了待ちが制限時間を超えました",
	"RUNTIME_ACCOUNTING_FAILED":      "検査用ファイルの容量記録を確認できませんでした",
	"INTERRUPTED":                    "検査が中断されました",
	"CANCELLED":                      "検査が中止されました",
	"REPORT_VALIDATION_FAILED":       "検査結果を確認できませんでした",
	"INPUT_MISMATCH":                 "記録したファイルと検査対象が一致しません",
	"INPUT_HASH_MISMATCH":            "ファイルの内容が検査前の記録と一致しません",
	"COPY_FAILED":                    "検査用のコピーまたは照合用の記録を作成できませんでした",
	"COPY_MISSING":                   "検査用のコピーが見つかりません",
	"COPY_UNAVAILABLE":               "検査用のコピーを開けませんでした",
	"PIPE_UNAVAILABLE":               "検査サービスへの受け渡し準備に失敗しました",
	"INVALID_RECEIPT":                "検査受付の応答を確認できませんでした",
	"INVALID_RESPONSE":               "検査サービスからの応答を確認できませんでした",
	"AWAITING_RECEIPT":               "検査受付の完了を待っています",
	"NO_VERDICT":                     "検査の最終判定を取得できませんでした",
	"NOT_FOUND":                      "検査サービスに該当の記録が見つかりません",
	"IDEMPOTENCY_CONFLICT":           "同じ受付キーで異なる内容が送信されました",
	"INTAKE_TERMINAL_WITHOUT_INPUT":  "原本の受け渡し前に受付が終了しました",
	"KEY_EXPIRED":                    "受付キーの有効期限が切れました",
	"INVALID_REQUEST":                "検査の依頼内容を受け付けられませんでした",
	"WORKSPACE_IO_ERROR":             "検査用ファイルを読み書きできません",
	"ACTIVE_CONTENT_REQUIRES_REVIEW": "マクロなどの動作を伴う内容は確認が必要です",
	"DOCX_FIELD_REQUIRES_REVIEW":     "文書のフィールド機能は確認が必要です",
	"XLSX_FORMULA_OR_CONNECTION":     "数式や接続を含む表は確認が必要です",
	"MALWARE_DETECTED":               "マルウェアを検出しました",
	"INCOMPLETE_REQUIRED_CHECKS":     "必須検査が未完了",
	"LIMIT_EXCEEDED":                 "検査の上限を超えています",
	"QUEUE_FULL":                     "検査待ちの枠が埋まっています",
	"SERVICE_UNAVAILABLE":            "検査サービスに接続できません",
	"RESOURCE_BUSY":                  "検査サービスの空き待ち",
	"VM_SLOT_BUSY":                   "仮想マシンが空き次第、自動で検査を始めます",
	"RECOVERY_REQUIRED":              "検査を再開するには復旧時の照合が必要です",
	"DEFINITION_UPDATE":              "ウイルス定義の更新待ち",
	"QUOTA_EXCEEDED":                 "検査用の保存容量が不足しています",
	"INTAKE_TIMEOUT":                 "24時間以内に検査を受け付けられませんでした",
}

// explainCodes translates comma- and space-separated reason codes without partial-substring matches.
func explainCodes(text string, overrides map[string]string) string {
	if text == "" {
		return ""
	}
	parts := strings.Split(text, ", ")
	for i, part := range parts {
		words := strings.Split(part, " ")
		for j, word := range words {
			if custom, ok := overrides[word]; ok {
				words[j] = custom
			} else if label, ok := explanationLabels[word]; ok {
				words[j] = label
			}
		}
		parts[i] = strings.Join(words, " ")
	}
	return strings.Join(parts, ", ")
}

// Explanation distinguishes the copy size limit from limits reached during inspection.
func (e entry) Explanation() string {
	if e.State == "SKIPPED" && e.Detail == "LIMIT_EXCEEDED" {
		if e.Size > broker.MaxParallelBytes {
			return fmt.Sprintf("並行検査の受付上限（%d MiB）を超えています", broker.MaxParallelBytes>>20)
		}
		return "受付時のサイズ上限を超えています"
	}
	var overrides map[string]string
	if e.Size > broker.MaxInputBytes && e.Inspection.Process != "not_started" {
		overrides = map[string]string{"LIMIT_EXCEEDED": fmt.Sprintf("%d MiBを超えるため、形式の確認と個別の展開検査はしていません", broker.MaxInputBytes>>20)}
	}
	if e.Inspection.Scope.StructureComplete {
		if overrides == nil {
			overrides = map[string]string{}
		}
		overrides["UNSUPPORTED_FORMAT"] = "拡張子か申告された形式が取り出しの条件に合いません"
	}
	return explainCodes(strings.TrimPrefix(e.Detail, "INCOMPLETE_REQUIRED_CHECKS, "), overrides)
}

// Show verified identifiers without disclosing paths from the archive.
func (e entry) Evidence() string {
	a := e.Inspection
	var parts []string
	if v := a.Versions; v != nil {
		parts = append(parts, fmt.Sprintf("%s 定義第%d世代 %s", v.Engine, v.DefinitionGeneration, v.DefinitionsSHA256))
		if d := v.Definitions; d != nil {
			parts = append(parts, fmt.Sprintf("main %d　daily %d　bytecode %d", d.Main, d.Daily, d.Bytecode))
		}
	}
	// Show the recorded diagnostics for either attempt.
	diagnostics := func(d *broker.ScanDiagnostics) {
		if d == nil {
			return
		}
		if d.ExitCode != nil {
			parts = append(parts, fmt.Sprintf("終了コード %d　標準エラー %d B", *d.ExitCode, d.StderrBytes))
		}
		for _, o := range d.Objects {
			parts = append(parts, strings.TrimSpace(o.ObjectID+" "+o.SHA256+" "+o.ReasonCode+" "+o.SignatureName))
		}
		if d.Affected > len(d.Objects) {
			parts = append(parts, fmt.Sprintf("ほか%d件", d.Affected-len(d.Objects)))
		}
	}
	if r := a.Retry; r != nil {
		parts = append(parts, strings.TrimSpace("初回 "+r.AttemptID+" "+r.Reason+" "+explainCodes(r.StopFailure, nil)))
		if r.VMUnstarted {
			parts = append(parts, "初回は仮想マシンが起動せず、未検査")
		}
		diagnostics(r.Diagnostics)
		parts = append(parts, "再試行1回")
	}
	if a.AttemptID != "" {
		parts = append(parts, a.AttemptID)
	}
	if a.StopFailure != "" {
		parts = append(parts, explainCodes(a.StopFailure, nil))
	}
	diagnostics(a.Diagnostics)
	return strings.Join(parts, "　")
}

// Report detections and incomplete scans separately from the release verdict.
func (e entry) Antivirus() string {
	a := e.Inspection
	switch {
	case e.Finished == 0:
		return "判定待ち"
	case a.Result == "detected":
		if a.Scope.OriginalResult == "detected" {
			return "原本で検出"
		}
		return "検出あり"
	case e.State == "SKIPPED" || a.Process == "not_started":
		return "未実施"
	case a.Process == "failed":
		return "検査失敗"
	case a.Process == "timed_out" || strings.Contains(e.Detail, "AV_TIME_LIMIT"):
		return "時間切れ"
	case a.Process == "":
		return "未記録"
	case a.Process == "unknown":
		return "結果不明"
	case a.Process == "completed" && a.Result == "clean" && a.Scope.OriginalResult == "clean":
		return "検査した範囲で検出なし"
	case a.Process == "completed" && a.EngineResult == "clean" && a.Scope.OriginalResult == "clean":
		return "検査した範囲で検出なし。全体は判定不能"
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
		if e.Finished != 0 && e.State != "SKIPPED" && (e.Inspection.Process == "" || e.Inspection.Process == "unknown") {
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
		format += fmt.Sprintf("、展開分のウイルス判定が確定したのは %d/%d 件", s.CheckedFiles, s.ExtractedFiles)
		if s.RespondedFiles > s.CheckedFiles {
			format += fmt.Sprintf("（応答 %d 件）", s.RespondedFiles)
		}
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
		format += "。展開すると100倍を超えるPDF内の画像は、寸法とデータ量が一致し、合計32 MiB以内でした"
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
		gaps = append(gaps, fmt.Sprintf("原本全体のウイルス検査（%d B）", e.Size))
	} else if s.OriginalResult != "clean" && s.OriginalResult != "detected" {
		gaps = append(gaps, "原本のウイルス判定")
	}
	if s.CheckedFiles < s.ExtractedFiles {
		gaps = append(gaps, fmt.Sprintf("展開分のウイルス判定 %d 件", s.ExtractedFiles-s.CheckedFiles))
	}
	if s.UnreadEntries > 0 {
		gaps = append(gaps, fmt.Sprintf("未展開と分かった項目 %d 件", s.UnreadEntries))
	}
	if strings.Contains(e.Detail, "DEFINITION_VERSION_UNAVAILABLE") {
		gaps = append(gaps, "使用したウイルス定義の版")
	}
	if !s.StructureComplete {
		gaps = append(gaps, "形式・内部構造")
		if e.Size > broker.MaxInputBytes && e.State != "SKIPPED" {
			gaps = append(gaps, "内部ファイルの個別検査は全件未実施（件数不明）")
		} else if s.EntryCountUnknown {
			gaps = append(gaps, "内部ファイルの総数")
		}
		if s.LargeMembers > 0 {
			gaps = append(gaps, fmt.Sprintf("100 MiBを超える内部ファイル %d 件の形式確認", s.LargeMembers))
		}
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

// A deliberate format hold is a successful probe only if its original was scanned.
func (e entry) probePassed() bool {
	a := e.Inspection
	if e.Finished == 0 || a.Retry != nil || a.Process != "completed" || a.Scope.UnreadEntries != 0 || a.Versions == nil || a.Versions.Definitions == nil {
		return false
	}
	if e.Ext == "tiff" {
		d := a.Diagnostics
		return e.State == "HOLD" && a.Result == "inconclusive" && a.Scope.OriginalResult == "hold" &&
			d != nil && d.StderrBytes > 0 && len(d.Objects) == 1 && d.Objects[0].SHA256 == e.Hash &&
			d.Objects[0].ReasonCode == "BROKEN_MEDIA" && d.Objects[0].SignatureName == "Heuristics.Broken.Media.TIFF.OutOfBoundsAccess"
	}
	if a.Result != "clean" || a.Scope.OriginalResult != "clean" {
		return false
	}
	switch e.Ext {
	case "txt":
		return e.State == "PASS" && a.Scope.StructureComplete && a.Scope.Format == "txt"
	case "other":
		return e.State == "HOLD" && a.Scope.Format == "unknown" && !a.Scope.StructureComplete && e.Detail == "INCOMPLETE_REQUIRED_CHECKS, UNSUPPORTED_FORMAT"
	case "zip":
		return e.State == "PASS" && a.Scope.StructureComplete && a.Scope.Format == "zip" && a.Scope.ExtractedFiles == 1 && a.Scope.RespondedFiles == 1 && a.Scope.CheckedFiles == 1
	}
	return false
}

// Count operational events separately from the final antivirus result.
func (s *summary) countInspection(e entry) {
	a := e.Inspection
	if strings.Contains(e.Detail, "VM_STOP_FAILED") || a.StopFailure != "" || a.Retry != nil && a.Retry.Reason == "VM_STOP_FAILED" {
		s.StopFailed++
	}
	if a.Retry != nil {
		s.Retried++
		s.Reasons["再試行の理由 · "+explainCodes(a.Retry.Reason, nil)]++
	}
	if e.Delivery == "READY" && e.Output != "" {
		s.Delivered++
	}
	if e.Finished == 0 {
		return
	}
	if !a.Scope.StructureComplete {
		s.StructureMissing++
		if (a.Process == "" || a.Process == "unknown") && e.State != "SKIPPED" {
			s.StructureUnknown++
		}
	}
	switch {
	case a.Result == "detected":
		s.Detected++
	case a.Process == "failed" || a.Process == "timed_out" || strings.Contains(e.Detail, "AV_TIME_LIMIT"):
		s.ScanFailed++
	case e.State == "SKIPPED" || a.Process == "not_started":
		s.NotStarted++
	case a.Process != "completed" || a.Result == "":
		s.Unknown++
	case a.Result == "clean" && a.Scope.OriginalResult == "clean":
		s.Clean++
	default:
		s.Inconclusive++
	}
}

// summarize counts recent submissions and flags older jobs that stalled or finished this week.
func summarize(rows []entry, now time.Time) summary {
	s := summary{LastSuccess: "なし", Reasons: map[string]int{}}
	since := now.AddDate(0, 0, -7).Unix()
	today := midnight(now)
	first := today
	days := map[time.Time]map[string]int64{}
	for _, e := range rows {
		if e.Finished == 0 && now.Unix()-e.Created >= 3600 {
			s.Waiting++
		}
		if e.LegacyProbe {
			if e.Created >= since {
				s.LegacyChecks++
				if e.State == "PASS" {
					s.LegacyPassed++
				}
			}
			continue
		}
		passed := e.State == "PASS"
		if e.Probe {
			passed = e.probePassed()
			day := midnight(time.Unix(e.Created, 0))
			if days[day] == nil {
				days[day] = map[string]int64{}
			}
			if slices.Contains(probeTypes, e.Ext) {
				_, duplicate := days[day][e.Ext]
				if !duplicate && passed {
					days[day][e.Ext] = e.Finished
				} else {
					days[day][e.Ext] = 0
				}
			}
			if day.Before(first) {
				first = day
			}
		}
		if !passed && (e.Created >= since || e.Finished >= since) {
			reason := strings.TrimSpace(e.Kind() + " · " + e.Status() + " " + e.Explanation())
			if e.Probe {
				reason = "自動確認（" + e.Ext + "）· "
				if r := e.Inspection.Retry; r != nil {
					reason += "初回の異常　" + explainCodes(r.Reason, nil) + "　再試行後　" + e.Status() + " " + e.Antivirus()
				} else {
					reason += strings.TrimSpace("期待した結果を確認できません　" + e.Antivirus() + " " + e.Explanation())
				}
			}
			if e.Created < since {
				reason = "7日より前に受付・直近7日間に判定　" + reason
			}
			s.Reasons[reason]++
		}
		if e.Probe || e.Created < since {
			continue
		}
		s.Total++
		s.countInspection(e)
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
	// A missing probe still counts toward the daily total.
	start := today.AddDate(0, 0, -6)
	for d := start; !d.After(today); d = d.AddDate(0, 0, 1) {
		if d.Before(first) || len(days) == 0 && s.LegacyChecks > 0 {
			continue
		}
		s.Checks += len(probeTypes)
		if len(days[d]) < len(probeTypes) {
			s.Missing = append(s.Missing, d.Format(time.DateOnly))
		}
	}
	// The last successful suite can predate the reporting week.
	var last int64
	for day, probes := range days {
		if day.After(today) {
			continue
		}
		var latest int64
		passed := 0
		for _, finished := range probes {
			if finished > 0 {
				passed++
				latest = max(latest, finished)
			}
		}
		if !day.Before(start) {
			s.Successful += passed
		}
		if passed == len(probeTypes) && latest > last {
			last = latest
			s.LastSuccess = time.Unix(last, 0).Format("2006-01-02 15:04")
		}
	}
	return s
}

// weekly reads the live queue independently of the scheduled collector.
func (t trial) weekly(out io.Writer) error {
	now := time.Now()
	rows, err := t.entries(false, now.AddDate(0, 0, -7).Unix())
	if err != nil {
		return err
	}
	s := summarize(rows, now)
	w := bufio.NewWriter(out)
	if info, err := os.Stat(filepath.Join(t.dir, "dejima.html")); err != nil || now.Sub(info.ModTime()) >= 30*time.Minute {
		fmt.Fprintln(w, "集計画面の更新を確認できません。自動処理の稼働状況を確認してください。")
	}
	fmt.Fprintf(w, "直近7日間の集計　ダウンロード %d 件\n", s.Total)
	fmt.Fprintf(w, "判定　合格 %d　保留 %d　取り出しを遮断 %d　失敗・中止 %d　受付不可 %d　処理中 %d\n", s.Passed, s.Held, s.Blocked, s.Failed, s.Skipped, s.Pending)
	fmt.Fprintln(w, s.InspectionSummary())
	fmt.Fprintln(w, s.OperationSummary())
	fmt.Fprintln(w, "遮断の対象はDejimaからの取り出しです。元のダウンロードや実行は止めません。")
	fmt.Fprintf(w, "自動確認　期待どおり %d / %d 件　最終成功 %s\n", s.Successful, s.Checks, s.LastSuccess)
	if s.LegacyChecks > 0 {
		fmt.Fprintf(w, "旧版の自動確認（テキストのみ）　合格の記録 %d / %d 件\n", s.LegacyPassed, s.LegacyChecks)
	}
	if len(s.Missing) > 0 {
		fmt.Fprintln(w, "自動確認の記録がそろっていない日", strings.Join(s.Missing, "、"))
	}
	fmt.Fprintf(w, "1時間以上待っているファイル %d 件\n", s.Waiting)
	for _, reason := range slices.Sorted(maps.Keys(s.Reasons)) {
		fmt.Fprintf(w, "%d 件　%s\n", s.Reasons[reason], reason)
	}
	return w.Flush()
}

// Show the antivirus breakdown in both the weekly report and the history page.
func (s summary) InspectionSummary() string {
	return fmt.Sprintf("ウイルス検査　検出 %d　検査失敗 %d　未検査 %d　結果不明 %d　判定不能 %d　検査範囲で検出なし %d",
		s.Detected, s.ScanFailed, s.NotStarted, s.Unknown, s.Inconclusive, s.Clean)
}

// Show the checks and actions that can overlap with antivirus results.
func (s summary) OperationSummary() string {
	return fmt.Sprintf("形式・構造の未確認 %d（うち未記録 %d）　VM停止確認失敗 %d　再試行 %d　自動保存を確認 %d",
		s.StructureMissing, s.StructureUnknown, s.StopFailed, s.Retried, s.Delivered)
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
		return "取り出しを遮断"
	case "RECOVERY_REQUIRED":
		return "停止確認待ち"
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
	rows, err := t.entries(false, 0)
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
	// Only the collector holds the directory lock, so a leftover file is stale.
	if err = os.WriteFile(temp, data.Bytes(), 0600); err != nil {
		return err
	}
	return os.Rename(temp, path)
}
