// Browser interface for intake, inspection and release over the local FileGate API.
"use strict";
let bootstrapToken = location.hash.slice(1);
history.replaceState(null, "", location.pathname);
let sessionToken = sessionStorage.getItem("filegate-session") || "";

// Find the interface element for a fixed control ID.
const $ = id => document.getElementById(id);
// Remove control characters before rendering untrusted data as text.
const clean = value => String(value ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "");
// Create an element with optional plain text and a CSS class.
const node = (tag, text, className) => {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = clean(text);
  if (className) element.className = className;
  return element;
};
// Identify jobs that no longer have processing in flight.
const terminal = job => ["FINISHED", "FAILED", "CANCELLED"].includes(job.phase);
const verdicts = {PASS: "合格（規定検査）", HOLD: "保留", BLOCK: "遮断", UNDECIDED: "判定前"};
const phases = {QUEUED: "取得待ち", ACQUIRING: "取得中", QUEUED_FOR_SCAN: "検査待ち", PREPARING: "検査の準備中", INSPECTING: "検査中", FINISHED: "完了", FAILED: "処理失敗", CANCELLED: "キャンセル済み"};
const reasonLabels = {
  UNSAFE_ARCHIVE_PATH: "危険なアーカイブパス", ARCHIVE_NAME_COLLISION: "アーカイブ内の名前の衝突", ARCHIVE_PATH_TYPE_CONFLICT: "アーカイブの階層の衝突", MALWARE_DETECTED: "マルウェア検知", UNEXPECTED_ARTIFACT_TYPE: "期待した形式と異なります", UNSUPPORTED_FORMAT: "対応範囲外の形式", DOCX_FIELD_REQUIRES_REVIEW: "文書のフィールド機能は確認が必要です", XLSX_FORMULA_OR_CONNECTION: "数式・接続を含む表計算ファイルは確認が必要です", ACTIVE_CONTENT_REQUIRES_REVIEW: "動作を伴う内容は確認が必要です", VM_STOP_FAILED: "終了処理失敗", INCOMPLETE_REQUIRED_CHECKS: "必須検査が未完了", INTERRUPTED: "検査中断", CANCELLED: "キャンセル", SCAN_TIMEOUT: "検査期限超過", RESULT_STALE: "再検査が必要",
  REVALIDATION_REQUIRED: "再検査が必要", INPUT_MISSING: "原本を利用できません", UPDATE_CLOCK_UNCERTAIN: "時刻の確認待ち", RELEASE_ABORT_REQUESTED: "取り出し中止を要求済み", RELEASE_ALREADY_PUBLISHED: "公開済みのため中止できません", RELEASE_ABORTED: "取り出しは中止済み", RELEASE_OUTPUT_UNVERIFIED: "公開後の最終確認ができません", RECOVERY_REQUIRED: "復旧時の照合が必要",
  AV_INTERNAL_LIMITS_NOT_FULLY_OBSERVABLE: "ウイルス検査の内部処理はすべてを確認できるわけではありません",
  ENCRYPTED_ARCHIVE: "暗号化された部分は検査できません", ARCHIVE_CORRUPT: "圧縮ファイルが壊れているため中身の検査が不完全です",
  ARCHIVE_PROFILE_UNSUPPORTED: "圧縮ファイルの構造や圧縮方式に対応していません", ARCHIVE_ENTRY_TYPE_CONFLICT: "圧縮ファイル内に種類を確認できない項目があります",
  ARCHIVE_SPECIAL_ENTRY: "リンクなどの特殊な項目は展開しません",
  LIMIT_EXCEEDED: "検査の上限を超えています", SCANNER_ERROR: "ウイルス検査を完了できませんでした",
  BROKEN_MEDIA: "画像などのデータに破損の兆候があります",
  HEURISTIC_ALERT: "不審な特徴が見つかり、ウイルスの有無を判定できません",
  AV_TIME_LIMIT: "ファイルごとのウイルス検査の制限時間に達しました",
  AV_RECURSION_LIMIT: "ウイルス検査で開ける入れ子の深さを超えました",
  AV_LIMIT_REACHED: "ウイルス検査の処理上限に達しました",
  DEFINITION_VERSION_UNAVAILABLE: "使用したウイルス定義の版を確認できません",
  EXPECTED_TYPE_REQUIRED: "形式の指定なし（取り出し不可）", WORKSPACE_IO_ERROR: "検査用ファイルを読み書きできません",
  INVALID_JSON: "JSONの書式に誤りがあるか、項目名が重複しています",
  ENCRYPTED_PDF: "PDFが暗号化されているため、内容を確認できません",
  PDF_STRUCTURE_UNVERIFIED: "PDFの内部構造を最後まで確認できません",
  PDF_ACTIVE_CONTENT: "PDFに自動処理や入力フォームなどがあるため、取り出せません",
  PDF_ATTACHMENTS: "添付ファイルなどを含むPDFは取り出せません",
  SCAN_ONLY_FORMAT: "この形式はウイルス検査の対象ですが、取り出しには対応していません",
  VM_START_FAILED: "検査用の仮想マシンを起動できませんでした", REPORT_VALIDATION_FAILED: "検査結果を確認できませんでした",
  DATABASE_STALE: "ウイルス定義の更新が必要です", DEFINITION_UPDATE: "ウイルス定義の更新待ち",
  VM_SLOT_BUSY: "ほかの処理が仮想マシンを使っています。空き次第、自動で検査を始めます",
  UPDATE_COOLDOWN: "次の更新まで待つ必要があります", UPDATE_STATE_UNKNOWN: "更新状態を確認できません",
  UPDATE_QEMU_UNAVAILABLE: "定義更新用の仮想マシンの構成を確認できません",
  RESOURCE_MONITOR_FAILED: "Macの資源の使用状況を確認できません", HOST_RESOURCE_PRESSURE: "Macのメモリが不足しています",
  INVALID_URL: "ファイルの直接URLを確認してください", DOWNLOAD_DESTINATION_DENIED: "許可されていない取得先です",
  INVALID_EXPECTED_SHA256: "SHA-256を16進数で64文字入力してください", QUOTA_EXCEEDED: "保存容量が不足しています",
  INPUT_HASH_MISMATCH: "指定したSHA-256とファイルの内容が一致しません", RESOURCE_BUSY: "ほかの処理が終わってから再試行してください",
  INPUT_TOO_LARGE: "250 MiB以下のファイルを指定してください", STORE_UNAVAILABLE: "保存データにアクセスできません",
  DESTINATION_IDENTITY_CHANGED: "登録時と同じ取り出し先か確認できません"
};
// Render a reason label together with its original code when a label is available.
const reasonText = code => reasonLabels[code] ? reasonLabels[code] + " / " + code : code;
// Format the receipt's byte count in bytes, KiB or MiB.
const sizeText = value => Number.isFinite(value) ? (value < 1024 ? value + " B" : value < 1048576 ? (value / 1024).toFixed(1) + " KiB" : (value / 1048576).toFixed(1) + " MiB") : "未確定";
// Format a timestamp in the browser's Japanese locale.
const dateText = value => value && !Number.isNaN(Date.parse(value)) ? new Date(value).toLocaleString("ja-JP") : "—";
// Create the status badge with styling for a known verdict.
const badge = value => node("span", verdicts[value] || value, "badge " + (["PASS", "HOLD", "BLOCK"].includes(value) ? value : ""));
let filter = "all", requestedPage = 0;
let selected = null, file = null, nextCursor = "", cursors = [""], pageIndex = 0, authenticated = false, refreshing = false;
let releaseEnabled = false, releaseCursor = "", pendingRelease = null;
let detailVersion = 0, listVersion = 0;
let detailSnapshot = "", listSnapshot = "";
// Identify unnamed jobs consistently in the list, details and deletion prompt.
const jobName = job => job.display_name || "ジョブ " + job.job_id.slice(-8);
const activeReleases = new Set();
const releaseChecks = new Map();
// Identify releases that reached a final recorded state.
const releaseTerminal = receipt => ["COMMITTED", "ABORTED", "PUBLISHED_UNVERIFIED"].includes(receipt.state);

// Display a status or error in the notice area.
function message(text, error = false) {
  $("message").textContent = clean(text);
  $("message").className = "notice" + (error ? " error" : "");
}
// Display an operation result only while its session remains open.
function sessionMessage(id, text, error = false, receipt = null) {
  if (!authenticated) return;
  if (id !== selected) {
    message("ジョブ " + id.slice(-8) + " · " + text, error);
    return;
  }
  pendingRelease = receipt && !releaseTerminal(receipt) ? receipt : null;
  $("operation").textContent = clean(text);
  $("operation").className = "notice" + (error ? " error" : "");
}
// Remove the browser's session and hide controls that require it.
function clearSession() {
  authenticated = false;
  $("delete-dialog").close();
  detailVersion++;
  sessionToken = ""; sessionStorage.removeItem("filegate-session");
  $("application").hidden = true;
  $("connection").hidden = true;
}
// Ask the user to open the UI again after the server rejects a session.
function requireAuthentication() {
  clearSession();
  message("認証が必要です。最初に使った dejima.command かターミナルのコマンドで開き直してください。", true);
}
// Keep retries bound to the original intake or release, even after a lost response.
function requestKey(name, prefix) {
  let key = sessionStorage.getItem(name);
  if (!key) {
    key = prefix + crypto.randomUUID();
    sessionStorage.setItem(name, key);
  }
  return key;
}

// Call the loopback API and handle JSON receipts and expired sessions.
async function api(path, options = {}) {
  const requestSession = sessionToken;
  let response;
  try {
    response = await fetch(path, {credentials: "omit", cache: "no-store", ...options,
      headers: {"X-FileGate-UI": "1", ...(requestSession ? {Authorization: "Bearer " + requestSession} : {}), ...(options.headers || {})}});
  } catch (_) {
    throw new Error("ローカルサービスに接続できません。");
  }
  if (response.status === 401) {
    if (requestSession === sessionToken) requireAuthentication();
    throw Object.assign(new Error("UI_AUTH_REQUIRED"), {status: 401});
  }
  let value;
  try {
    value = await response.json();
  } catch (_) {
    if (response.ok) throw new Error("ローカルサービスからの応答を読み取れませんでした。");
  }
  if (!response.ok) {
    const error = new Error(value?.error?.code || "REQUEST_FAILED");
    error.status = response.status;
    error.receipt = value?.error?.receipt;
    error.releaseReceipt = error.receipt?.release_id ? error.receipt : null;
    throw error;
  }
  return value;
}

// Distinguish a name or type mismatch from an unreadable file.
function verdictReasons(job) {
  return (job.reason_codes || []).map(/* Explain a metadata mismatch while retaining the code. */ code => code === "UNSUPPORTED_FORMAT" && job.scan_details?.scope?.structure_complete ? "拡張子か申告された形式が取り出しの条件に合いません / " + code : code);
}

// Compare only list fields so progress and evidence updates stay in the detail pane.
function jobSummary(job) {
  const {job_id, created_at, phase, verdict} = job;
  const codes = [...verdictReasons(job), ...(job.execution_errors || [])];
  if (job.wait_reason) codes.push(job.wait_reason);
  if (terminal(job)) codes.push(...(job.release?.reason_codes || []));
  return {job_id, created_at, phase, verdict, name: jobName(job), size: job.input_receipt?.byte_size, codes};
}

// Render the current jobs page and its navigation controls.
function renderJobs(jobs) {
  const rows = jobs.map(jobSummary);
  const snapshot = JSON.stringify([rows, pageIndex, !!nextCursor]);
  if (snapshot === listSnapshot) return;
  listSnapshot = snapshot;
  const focused = document.activeElement?.dataset?.jobId;
  $("jobs").replaceChildren();
  $("job-count").textContent = jobs.length + " 件表示中";
  if (!jobs.length) $("jobs").append(node("p", pageIndex || filter !== "all" ? "このページに該当する検査はありません。" : "まだ受付はありません。ファイルまたは直接URLから検査を依頼できます。", "empty"));
  for (const job of rows) {
    const row = node("button", undefined, "job-row");
    row.type = "button";
    row.dataset.jobId = job.job_id;
    row.setAttribute("aria-current", String(selected === job.job_id));
    const info = node("span", undefined, "job-info");
    info.append(node("bdi", job.name, "job-name"), node("span", dateText(job.created_at) + " · " + sizeText(job.size) + " · " + (phases[job.phase] || job.phase), "job-meta"));
    const labels = [...new Set(job.codes.map(/* Keep unknown reasons visible. */ code => reasonLabels[code] || code))];
    if (labels.length) info.append(node("span", labels.join(" / "), "job-reason"));
    const symbol = node("span", undefined, "file-icon");
    symbol.setAttribute("aria-hidden", "true");
    row.append(symbol, info, badge(job.verdict));
    // Select the job represented by this row.
    row.addEventListener("click", async () => {
      if (selected !== job.job_id || !detailSnapshot) {
        selectJob(job.job_id);
        await loadDetail(job.job_id);
      }
      if (selected === job.job_id && $("back").offsetWidth) {
        $("detail-title").focus({preventScroll: true});
        $("detail-title").scrollIntoView({block: "start"});
      }
    });
    $("jobs").append(row);
    if (focused === job.job_id) row.focus({preventScroll: true});
  }
  $("page").textContent = (pageIndex + 1) + " ページ";
  $("pagination").hidden = pageIndex === 0 && !nextCursor;
  $("previous").disabled = pageIndex === 0;
  $("next").disabled = !nextCursor;
}

// Render a description list of labels and values.
function facts(items) {
  const list = node("dl", undefined, "facts");
  for (const [name, value] of items) list.append(node("dt", name), node("dd", value));
  return list;
}
// Render a titled reason list when reason codes are present.
function reasons(container, title, values) {
  if (!values?.length) return;
  container.append(node("h3", title));
  const list = node("ul", undefined, "reason-list");
  for (const value of values) list.append(node("li", reasonText(value)));
  container.append(list);
}

// Render the selected job's result, evidence and available actions.
function renderDetail(job, history, destinations) {
  const body = node("div", undefined, "detail-body");
  const title = node("div", undefined, "detail-title");
  title.append(node("bdi", jobName(job)), badge(job.verdict));
  body.append(title, node("p", (phases[job.phase] || job.phase) + " · " + sizeText(job.input_receipt?.byte_size) + " · " + dateText(job.created_at) + " 受付", "detail-meta"));
  if (terminal(job)) renderInspection(body, job);
  reasons(body, "判定の理由", verdictReasons(job));
  reasons(body, "確認済みの拒否根拠", (job.confirmed_rejections || []).map(/* Read a confirmed rejection code. */ item => item.reason_code));
  reasons(body, "実行時の異常", job.execution_errors);
  const progress = job.progress;
  if (!terminal(job) && progress) {
    const stages = {format: "形式・構造の検査対象を確認中", av: "ウイルス検査中", finalizing: "結果の照合・終了確認"};
    body.append(node("h3", "現在の工程"), node("p", stages[progress.stage] || "確認中"));
    if (progress.manifest_complete) body.append(node("p", "形式・構造の必須検査完了 " + progress.format_completed_count + " 件／対象 " + progress.format_target_count + " 件"), node("p", "ウイルス検査の対象 " + progress.av_input_count + " 件／通常結果 " + progress.av_normal_result_count + " 件"));
    else if (progress.av_input_count) body.append(node("p", "形式・構造の検査は未完了です。ウイルス検査の対象 " + progress.av_input_count + " 件"));
    else body.append(node("p", "総対象は列挙完了後に表示します。"));
  }
  if (job.wait_reason) reasons(body, "待機理由", [job.wait_reason]);
  if (job.update_id || job.wait_reason === "DEFINITION_UPDATE") body.append(node("h3", "ウイルス定義の更新"), facts([["更新ID", job.update_id || "未提供"], ["次回可能日時", job.next_allowed_at ? dateText(job.next_allowed_at) : "未確定"]]));
  renderRelease(body, job, destinations);
  renderActions(body, job);
  renderHistory(body, job, history, destinations);
  renderEvidence(body, job);
  $("delete-dialog").close();
  for (const item of body.querySelectorAll("details")) item.open = $(item.id)?.open ?? false;
  $("detail").replaceChildren(body);
}

// Show coverage independently of the release verdict.
function renderInspection(body, job) {
  const av = job.coverage || {};
  const details = job.scan_details;
  const scope = details?.scope;
  let result = {not_started: "未実施", timed_out: "時間切れ", failed: "検査失敗", unknown: "結果不明"}[av.av_process_status] || "判定不能";
  if (av.av_result === "detected") result = scope?.original_result === "detected" ? "原本で検出" : "検出あり";
  else if (job.reason_codes?.includes("AV_TIME_LIMIT") && !["not_started", "failed"].includes(av.av_process_status)) result = "時間切れ";
  else if (av.av_process_status === "completed" && av.av_result === "clean") result = "検査した範囲で検出なし";
  else if (av.av_process_status === "completed" && details?.engine_result === "clean" && scope?.original_result === "clean") result = "検査した範囲で検出なし。全体は判定不能";
  else if (av.av_process_status === "completed" && ["clean", "hold"].includes(scope?.original_result)) result = "原本を検査しましたが、全体は判定できません";
  const items = [["ウイルス検査", result]];
  if (scope?.format) {
    const format = {unknown: "形式不明", txt: "テキスト"}[scope.format] || scope.format.toUpperCase();
    items.push(["追加検査", format + (scope.structure_complete ? "（構造を確認済み）" : "（構造は未確認）")]);
    if (scope.pdf_bookmarks_recounted) items.push(["PDFのしおり", "件数が未記入か0のため、数え直しました"]);
    if (scope.pdf_bookmarks_forward_only) items.push(["しおりの注意点", "一部のしおりは前の項目や親の項目に戻れない可能性があります"]);
    if (scope.pdf_legacy_tabs) items.push(["PDFのTabキー", "PDFのバージョンが古いため、移動順を個別に確認しました"]);
    if (scope.pdf_image_size_verified) items.push(["展開すると100倍を超えるPDF内の画像", "寸法とデータ量が一致し、合計32 MiB以内でした"]);
    if (scope.pdf_javascript_action) items.push(["PDFのJavaScript", "実行設定があります。検査中にコードは実行していません"]);
    if (scope.extracted_files) items.push(["展開分の判定が確定", scope.checked_files + " / " + scope.extracted_files + " 件"]);
    if (scope.responded_files > scope.checked_files) items.push(["展開分の応答", scope.responded_files + " 件"]);
    if (scope.checked_files < scope.extracted_files) items.push(["展開分の判定不能", (scope.extracted_files - scope.checked_files) + " 件"]);
    if (scope.unread_entries) items.push(["未展開と分かった項目", scope.unread_entries + " 件"]);
    if (scope.entry_count_unknown) items.push(["内部ファイルの総数", "未確認"]);
    if (scope.large_members) items.push(["100 MiBを超える内部ファイル", scope.large_members + " 件（形式は未確認）"]);
  } else items.push(["追加検査", "未記録"]);
  items.push(["取り出し", job.release?.eligible ? "可" : "不可"]);
  body.append(facts(items));
}

// Show recorded inspection limits, input identity and version information.
function renderEvidence(body, job) {
  const coverage = job.coverage || {};
  const inspection = job.scan_details || job.progress;
  // Display a count when the inspection reported an integer.
  const count = value => Number.isInteger(value) ? value + " 件" : "未確定";
  const avInputs = inspection?.manifest_complete ? count(inspection.av_input_count) : "総対象未確定（記録済み " + (inspection?.av_input_count ?? coverage.required_av_input_count ?? 0) + " 件）";
  const checks = node("details");
  checks.id = "coverage";
  checks.append(node("summary", "検査の範囲と結果"), facts([["必須検査", coverage.required_checks_complete ? "完了" : "未完了"], ["形式・構造の対象", count(inspection?.format_target_count)], ["形式・構造の完了", count(inspection?.format_completed_count)], ["ウイルス検査の対象", avInputs], ["通常結果", count(inspection?.av_normal_result_count ?? coverage.av_normal_result_count)], ["検査の実行状態", coverage.av_process_status || "未提供"], ["検査エンジンの結果", inspection?.engine_result || coverage.av_result || "未提供"], ["全体の判定", coverage.av_result || "未提供"], ["プロファイル", coverage.profile_id || "未提供"]]));
  reasons(checks, "確認できる範囲の制約", coverage.known_limitations);
  if (job.retry) {
    checks.append(facts([["再試行前の試行ID", job.retry.attempt_id], ["再試行の理由", job.retry.reason], ["初回の停止確認", job.retry.stop_failure || "確認済み"]]));
    if (job.retry.vm_unstarted) checks.append(facts([["初回の検査", "仮想マシンが起動せず、未検査"]]));
  }
  if (job.stop_failure) checks.append(facts([["停止確認の失敗", job.stop_failure]]));
  const diagnostic = inspection?.diagnostics;
  if (diagnostic) {
    checks.append(facts([["終了コード", diagnostic.exit_code ?? "未取得"], ["標準エラー", diagnostic.stderr_bytes + " B"], ["検出・判定不能の対象", count(diagnostic.affected)]]));
    for (const item of diagnostic.objects || []) {
      checks.append(facts([["対象ID", item.object_id], ["SHA-256", item.sha256], ["理由", item.reason_code], ["検出名", item.signature_name || "なし"]]));
    }
    if (diagnostic.affected > (diagnostic.objects?.length || 0)) checks.append(node("p", "先頭の8件を表示しています。"));
  }
  const input = node("details");
  input.id = "identifiers";
  input.append(node("summary", "受付情報とSHA-256"), facts([["受付状態", job.intake_status], ["受付日時", dateText(job.created_at)], ["終了日時", dateText(job.finished_at)], ["原本の保持", job.input_receipt ? (job.input_receipt.content_available ? "保持中" : "利用不可") : "未確定"], ["終了・回収", job.runtime_cleanup_complete ? "確認済み" : "確認待ち"], ["SHA-256", job.input_receipt?.sha256 || "未確定"], ["ジョブID", job.job_id], ["試行ID", job.attempt_id || "未確定"]]));
  body.append(checks, input);
  const versions = inspection?.versions;
  if (versions) {
    const details = node("details");
    details.id = "versions";
    details.append(node("summary", "検査時の構成と定義の版"), facts([["エンジン", versions.engine], ["ポリシー", versions.policy_id], ["定義の更新ID", versions.definition_update_id], ["定義の世代", versions.definition_generation], ["サービス SHA-256", versions.host_sha256], ["実行構成 SHA-256", versions.worker_sha256], ["ビルド SHA-256", versions.build_sha256], ["形式プロファイル SHA-256", versions.formats_sha256], ["AV実行ファイル SHA-256", versions.engine_sha256], ["AVビルド情報 SHA-256", versions.scanner_manifest_sha256], ["AV設定 SHA-256", versions.configuration_sha256], ["定義セット SHA-256", versions.definitions_sha256], ["観測仕様 SHA-256", versions.observations_sha256]]));
    if (versions.definitions) details.append(facts([["main", versions.definitions.main], ["daily", versions.definitions.daily], ["bytecode", versions.definitions.bytecode]]));
    body.append(details);
  } else body.append(node("p", "検査時の構成と定義の版は未記録です。", "detail-note"));
}

// Limit actions to those available at the current stage of the job.
function renderActions(body, job) {
  if (!terminal(job)) {
    const cancel = node("button", "検査をキャンセル", "quiet");
    cancel.type = "button";
    // Cancel the selected job from its details.
    cancel.addEventListener("click", () => action(job.job_id, "cancel", cancel));
    body.append(cancel);
    return;
  }
  const actions = node("div", undefined, "detail-actions");
  const rescan = node("button", "保存原本を再検査", "quiet");
  rescan.type = "button";
  rescan.disabled = !job.input_receipt?.content_available || !job.runtime_cleanup_complete;
  // Start a new inspection attempt for the saved input.
  rescan.addEventListener("click", () => action(job.job_id, "attempts", rescan));
  actions.append(rescan);
  if (["HOLD", "BLOCK"].includes(job.verdict)) {
    const remove = node("button", "原本を削除", "quiet remove");
    remove.type = "button";
    remove.disabled = rescan.disabled;
    // Bind confirmation to the specific input shown in the prompt.
    remove.addEventListener("click", () => {
      $("delete-name").textContent = clean(jobName(job)) + " · " + sizeText(job.input_receipt.byte_size) + " · " + dateText(job.created_at) + " 受付";
      // Delete the retained input and update the selected job.
      $("delete-confirm").onclick = () => {
        $("delete-dialog").close();
        action(job.job_id, "delete-original", remove);
      };
      $("delete-dialog").showModal();
    });
    actions.append(remove);
  }
  body.append(actions);
  if (rescan.disabled) body.append(node("p", job.input_receipt?.content_available ? "終了・回収の確認を待っています。" : "保存した原本を利用できません。", "detail-note"));
}
// Dismiss the prompt without touching the retained input.
$("delete-cancel").addEventListener("click", () => $("delete-dialog").close());

// Derive the session-storage key for a job and release destination.
function releaseKey(jobID, destination) {
  return "filegate-release-" + jobID + "-" + destination;
}
// Render release eligibility and destination controls.
function renderRelease(body, job, destinations) {
  if (!releaseEnabled || !job.release?.eligible) {
    if (terminal(job)) {
      const codes = (job.release?.reason_codes || []).filter(/* Omit reasons already shown with the verdict. */ code => !job.reason_codes?.includes(code));
      if (codes.length) reasons(body, "取り出しできない理由", codes);
      else body.append(node("p", "現在、この原本は取り出せません。", "detail-note"));
    }
    return;
  }
  if (!destinations.some(/* Check for a usable destination. */ item => item.enabled)) {
    body.append(node("p", "利用できる取り出し先が登録されていません。", "notice"));
    return;
  }
  const actions = node("div", undefined, "release-form");
  const label = node("label", "取り出し先");
  const destination = node("select");
  destination.setAttribute("aria-label", "取り出し先");
  for (const item of destinations) {
    const option = node("option", item.destination_id + (item.enabled ? "" : "（利用停止）"));
    option.value = item.destination_id; option.disabled = !item.enabled;
    option.selected = item.enabled && item.destination_id === "outbox";
    destination.append(option);
  }
  const selectionKey = "filegate-release-destination-" + job.job_id;
  const saved = sessionStorage.getItem(selectionKey);
  if (destinations.some(/* Keep the chosen destination even if it was disabled. */ item => item.destination_id === saved)) destination.value = saved;
  destination.disabled = activeReleases.has(job.job_id);
  const button = node("button");
  button.type = "button";
  // Distinguish retries from first releases for the selected destination.
  function updateButton() {
    const key = sessionStorage.getItem(releaseKey(job.job_id, destination.value));
    button.textContent = key ? "同じ操作を再試行・照会" : "原本を取り出す";
    button.disabled = destination.disabled || !destinations.some(/* Match the current enabled destination. */ item => item.destination_id === destination.value && item.enabled);
  }
  updateButton();
  // Store the last destination and recompute whether a release can be requested.
  destination.addEventListener("change", () => {
    sessionStorage.setItem(selectionKey, destination.value);
    updateButton();
  });
  // Submit or replay a release to the selected destination.
  button.addEventListener("click", () => submitRelease(job.job_id, destination.value, button));
  label.append(destination); actions.append(label, button); body.append(actions);
}

// Bind each history page's controls to the receipts returned with that page.
function renderHistory(body, job, {releases, next_cursor}, destinations) {
  const enabled = releaseEnabled && job.release?.eligible && !activeReleases.has(job.job_id);
  if (!releases.length && !releaseCursor) {
    body.append(node("p", "取り出し履歴はありません。", "detail-note"));
    return;
  }
  body.append(node("h3", "取り出し履歴"));
  for (const receipt of releases) {
    if (receipt.release_id === pendingRelease?.release_id) {
      showReleaseResult(job.job_id, {...receipt, replayed: pendingRelease.replayed});
    }
    const section = node("section", undefined, "release-entry");
    section.append(node("strong", releaseState(receipt)), facts([["取り出しID", receipt.release_id], ["出力先", receipt.destination_id], ["出力名", receipt.output_name], ["状態", receipt.state], ["公開状態", receipt.publication_status], ["出力の最終確認", receipt.output_state], ["中止の結果", receipt.abort_outcome || "未要求"], ["資源の精算", receipt.resources_finalized ? "完了" : "未完了"], ["受付日時", dateText(receipt.created_at)], ["終了日時", dateText(receipt.finalized_at)]]));
    reasons(section, "取り出しの理由", receipt.reason_codes);
    const controls = node("div", undefined, "detail-actions");
    const check = node("button", "出力の現在状態を照合", "quiet");
    check.type = "button";
    // Check the receipt against the current output and retain the last observation.
    check.addEventListener("click", async () => {
      check.disabled = true;
      try {
        const value = await api("/v1/releases/" + encodeURIComponent(receipt.release_id));
        releaseChecks.set(receipt.release_id, {receipt: value, checkedAt: new Date().toISOString()});
        if (selected === job.job_id) {
          detailSnapshot = "";
          await loadDetail(job.job_id);
        }
      } catch (error) { check.disabled = false; sessionMessage(job.job_id, reasonText(error.message), true); }
    });
    controls.append(check);
    const checked = releaseChecks.get(receipt.release_id);
    if (checked) section.append(facts([["出力照合日時", dateText(checked.checkedAt)], ["照合時の出力", checked.receipt.current_output_state], ["最終検証", checked.receipt.final_validation], ["出力同期", checked.receipt.output_sync_confirmation]]));
    if (!releaseTerminal(receipt) && !receipt.abort_requested) {
      const abort = node("button", "取り出しを中止", "quiet");
      abort.type = "button"; abort.disabled = activeReleases.has(job.job_id);
      // Request an abort for the release shown in this entry.
      abort.addEventListener("click", () => abortRelease(job.job_id, receipt.release_id, abort));
      controls.append(abort);
    }
    if (releaseTerminal(receipt) && enabled && sessionStorage.getItem(releaseKey(job.job_id, receipt.destination_id) + "-receipt") === receipt.release_id && destinations.some(/* Match the receipt’s enabled destination. */ item => item.destination_id === receipt.destination_id && item.enabled)) {
      const create = node("button", "この出力先へ新しく取り出す", "quiet");
      create.type = "button";
      // Start a separate release with a fresh idempotency key.
      create.addEventListener("click", () => {
        if (activeReleases.has(job.job_id)) return;
        const storageKey = releaseKey(job.job_id, receipt.destination_id);
        sessionStorage.setItem(storageKey, "release_" + crypto.randomUUID());
        sessionStorage.removeItem(storageKey + "-receipt");
        submitRelease(job.job_id, receipt.destination_id, create);
      });
      controls.append(create);
    }
    section.append(controls); body.append(section);
  }
  const pages = node("div", undefined, "detail-actions");
  if (releaseCursor) {
    const latest = node("button", "先頭の履歴", "quiet"); latest.type = "button";
    // Return to the first release-history page.
    latest.addEventListener("click", () => { releaseCursor = ""; refresh(); }); pages.append(latest);
  }
  if (next_cursor) {
    const older = node("button", "次の履歴", "quiet"); older.type = "button";
    // Request the next page of older release receipts.
    older.addEventListener("click", () => { releaseCursor = next_cursor; refresh(); }); pages.append(older);
  }
  if (pages.childElementCount) body.append(pages);
}
// Fetch the selected job and release page without rendering stale responses.
async function loadDetail(id, listedJob) {
  const version = ++detailVersion;
  const cursor = releaseCursor;
  const parameters = new URLSearchParams({limit: "100"});
  if (cursor) parameters.set("cursor", cursor);
  const path = "/v1/jobs/" + encodeURIComponent(id);
  try {
    const [job, history] = await Promise.all([listedJob || api(path), api(path + "/releases?" + parameters)]);
    const destinations = releaseEnabled && job.release?.eligible ? (await api("/v1/release-destinations")).destinations : [];
    if (version !== detailVersion || cursor !== releaseCursor) return;
    const snapshot = JSON.stringify([job, history, cursor, destinations]);
    if (snapshot === detailSnapshot) return;
    renderDetail(job, history, destinations);
    detailSnapshot = snapshot;
  } catch (error) {
    if (version !== detailVersion || cursor !== releaseCursor) return;
    detailSnapshot = "";
    $("delete-dialog").close();
    $("detail").replaceChildren(node("p", "詳細を取得できませんでした。更新してください。 " + reasonText(error.message), "notice error"));
  }
}
// Describe the recorded release state independently of the inspection verdict.
function releaseState(receipt) {
  const labels = {PREPARED: "取り出し準備中", READY: "出力待ち", COMMITTED: "取り出し完了", ABORT_REQUESTED: "中止を要求済み", ABORTED: "取り出し中止済み", PUBLISHED_UNVERIFIED: "公開後の最終確認ができません", REVALIDATION_REQUIRED: "再検査が必要です", RECOVERY_REQUIRED: "復旧時の照合待ち"};
  return labels[receipt.state] || receipt.state;
}
// Format a release receipt for the notice area.
function releaseMessage(receipt) {
  return (receipt.replayed ? "同じ取り出し操作の結果です。" : "") + releaseState(receipt) + " / 公開状態: " + receipt.publication_status + " / 資源精算: " + (receipt.resources_finalized ? "完了" : "未完了");
}
// The first response can precede publication. Follow only this receipt in the history.
function showReleaseResult(id, receipt) {
  sessionMessage(id, releaseMessage(receipt), false, receipt);
}
// Submit or replay a release while retaining its request key and receipt.
async function submitRelease(id, destination, button) {
  if (activeReleases.has(id)) return;
  activeReleases.add(id); button.disabled = true;
  const storageKey = releaseKey(id, destination);
  try {
    const key = requestKey(storageKey, "release_");
    const receipt = await api("/v1/jobs/" + encodeURIComponent(id) + "/release", {method: "POST", headers: {"Content-Type": "application/json", "Idempotency-Key": key}, body: JSON.stringify({destination_id: destination})});
    sessionStorage.setItem(storageKey + "-receipt", receipt.release_id);
    showReleaseResult(id, receipt);
  } catch (error) {
    if (error.releaseReceipt) sessionStorage.setItem(storageKey + "-receipt", error.releaseReceipt.release_id);
    sessionMessage(id, error.releaseReceipt ? releaseMessage(error.releaseReceipt) + " / " + reasonText(error.message) : "同じ操作のキーを保持しています。再試行で受付を照会します。 / " + reasonText(error.message), true);
  } finally {
    activeReleases.delete(id);
    if (selected === id) { releaseCursor = ""; detailSnapshot = ""; }
    await refresh();
  }
}
// Request cancellation of a release and refresh the current receipt.
async function abortRelease(jobID, releaseID, button) {
  if (activeReleases.has(jobID)) return;
  activeReleases.add(jobID); button.disabled = true;
  try {
    const receipt = await api("/v1/releases/" + encodeURIComponent(releaseID) + "/abort", {method: "POST"});
    sessionMessage(jobID, "中止の状態: " + (receipt.abort_outcome || receipt.state) + " / 資源精算: " + (receipt.resources_finalized ? "完了" : "未完了"));
  } catch (error) {
    sessionMessage(jobID, error.releaseReceipt ? releaseMessage(error.releaseReceipt) + " / " + reasonText(error.message) : reasonText(error.message), true);
  } finally {
    activeReleases.delete(jobID);
    if (selected === jobID) detailSnapshot = "";
    await refresh();
  }
}
// Select a job and reset release history pagination.
function selectJob(id) {
  if (id === selected) return;
  detailVersion++;
  detailSnapshot = "";
  selected = id;
  releaseCursor = "";
  pendingRelease = null;
  $("operation").textContent = "";
  $("delete-dialog").close();
  for (const row of $("jobs").querySelectorAll(".job-row")) row.setAttribute("aria-current", String(row.dataset.jobId === id));
  $("detail").replaceChildren(node("p", id ? "読み込み中…" : "一覧から検査を選択してください。", "empty"));
}
// Refresh the current list and selected job without overlapping requests.
async function refresh() {
  if (!authenticated) return;
  const version = ++listVersion;
  if (refreshing) return;
  refreshing = true;
  const selection = detailVersion;
  try {
    const parameters = new URLSearchParams({limit: "20", state: filter});
    if (cursors[requestedPage]) parameters.set("cursor", cursors[requestedPage]);
    const {jobs, next_cursor} = await api("/v1/jobs?" + parameters);
    if (!authenticated || version !== listVersion) return;
    const changedPage = pageIndex !== requestedPage;
    pageIndex = requestedPage;
    nextCursor = next_cursor || "";
    if ($("refresh-error").textContent) {
      $("refresh-error").textContent = "";
      $("status").textContent = "ローカル接続中";
      $("status").classList.remove("offline");
      $("detail").inert = false;
    }
    renderJobs(jobs);
    if (changedPage) {
      $("jobs-title").focus({preventScroll: true});
      $("jobs-title").scrollIntoView({block: "start"});
    }
    if (selection === detailVersion) {
      if (!selected && jobs.length) selectJob(jobs[0].job_id);
      if (selected) await loadDetail(selected, jobs.find(/* Reuse details from the current page. */ job => job.job_id === selected));
    }
  } catch (error) {
    if (version === listVersion) {
      $("refresh-error").textContent = "一覧を更新できませんでした。表示中の情報は古い可能性があります。 " + reasonText(error.message);
      $("status").textContent = "更新停止中";
      $("status").classList.add("offline");
      $("delete-dialog").close();
      $("detail").inert = true;
      requestedPage = pageIndex;
    }
  }
  finally {
    refreshing = false;
    if (version !== listVersion) refresh();
  }
}
// Send a job action and reload its state.
async function action(id, operation, button) {
  button.disabled = true;
  const deleting = operation === "delete-original";
  try {
    await api((deleting ? "/ui/jobs/" : "/v1/jobs/") + encodeURIComponent(id) + "/" + operation, {method: "POST"});
    if (selected === id) detailSnapshot = "";
    await refresh();
    sessionMessage(id, deleting ? "原本を削除しました。検査結果と履歴は保持しています。" : operation === "cancel" ? "キャンセル要求を受け付けました。終了・回収の状態をご確認ください。" : "保存原本の再検査を受け付けました。");
  } catch (error) { button.disabled = false; sessionMessage(id, reasonText(error.message), true); }
}
// Format the outcome and replay status of an intake receipt.
function receiptMessage(receipt) {
  const reference = " 受付状態: " + receipt.intake_status + " / " + receipt.job_id;
  if (receipt.replayed) return "前回の受付結果です。今回のファイルは取り込んでいません。" + reference;
  if (["FAILED", "CANCELLED"].includes(receipt.intake_status)) return "原本を取り込めませんでした。" + reference;
  return (receipt.current_input_checked ? "原本を取り込みました。" : "取得を予約しました。原本の取り込みはまだ完了していません。") + reference;
}
const sizeLimit = 250 * 1048576;
// Invalidate a previous submission on edit, allocating the next key only on submit.
function resetIntake(kind) {
  sessionStorage.removeItem("filegate-" + kind + "-key");
  $(kind + "-submit").textContent = "検査を依頼";
  const oversized = kind === "file" && file?.size > sizeLimit;
  $(kind + "-receipt").textContent = oversized ? reasonLabels.INPUT_TOO_LARGE : "";
  $(kind + "-receipt").classList.toggle("error", oversized);
}
// Record the selected file and reset its intake key.
function chooseFile(value) {
  if ($("file").disabled) return;
  file = value || null;
  resetIntake("file");
  // Keep the File object above. Clearing the picker makes reselecting the same path a new intake.
  $("file").value = "";
  $("file-prompt").hidden = !!file;
  $("selected-file").hidden = !file;
  $("selected-file").textContent = clean(file?.name);
  $("file-hint").textContent = file ? sizeText(file.size) + " · クリックして変更" : "1ファイル · 最大 250 MiB";
  $("clear-file").hidden = !file;
  $("file-submit").disabled = !file || file.size > sizeLimit;
}
// Encode upload metadata for the URL-safe request header.
function encodedMetadata(metadata) {
  const bytes = new TextEncoder().encode(JSON.stringify(metadata));
  return btoa(Array.from(bytes, /* Convert one UTF-8 byte to a binary-string character. */ value => String.fromCharCode(value)).join("")).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
// Submit a file or URL and keep its key available for retries.
async function submit(kind, button) {
  if (button.disabled) return;
  const fields = button.form.elements;
  const feedback = $(kind + "-receipt");
  feedback.textContent = "";
  feedback.classList.remove("error");
  const hash = $(kind + "-hash").value.toLowerCase();
  for (const field of fields) field.disabled = true;
  button.textContent = "受付中…";
  try {
    const key = requestKey("filegate-" + kind + "-key", "intake_");
    let path, options;
    if (kind === "file") {
      if (!file || file.size > sizeLimit) throw new Error("INPUT_TOO_LARGE");
      const metadata = {source_kind: "upload", idempotency_key: key, display_name: file.name};
      if (file.type) metadata.declared_media_type = file.type;
      if ($("file-type").value) metadata.expected_type = $("file-type").value;
      if (hash) metadata.expected_sha256 = hash;
      path = "/v1/jobs/file";
      options = {method: "POST", body: file, headers: {"Content-Type": "application/octet-stream", "Idempotency-Key": key, "X-FileGate-Metadata": encodedMetadata(metadata)}};
    } else {
      path = "/v1/jobs/url";
      options = {method: "POST", headers: {"Content-Type": "application/json", "Idempotency-Key": key},
        body: JSON.stringify({source_kind: "url", idempotency_key: key, url: $("source-url").value, expected_type: $("url-type").value, ...(hash ? {expected_sha256: hash} : {})})};
    }
    const receipt = await api(path, options);
    feedback.textContent = receiptMessage(receipt);
    if (!authenticated) return;
    resetPage("all");
    selectJob(receipt.job_id);
    button.textContent = "同じ受付を照会";
    await refresh();
  } catch (error) {
    feedback.classList.add("error");
    if (error.status === 400 && !error.receipt) {
      button.textContent = "検査を依頼";
      feedback.textContent = "受付できませんでした。入力内容を確認してください。 / " + reasonText(error.message);
    } else {
      button.textContent = "同じ受付を再試行";
      feedback.textContent = error.receipt ? receiptMessage(error.receipt) + " / " + reasonText(error.message) :
        "受付を確認できませんでした。通信再試行では同じキーを使います。 / " + reasonText(error.message);
    }
  } finally {
    for (const field of fields) field.disabled = false;
  }
}

for (const button of $("source").children) {
  // Switch intake methods without losing either form's retry state.
  button.addEventListener("click", () => {
    for (const item of $("source").children) {
      item.setAttribute("aria-pressed", String(item === button));
      $(item.getAttribute("aria-controls")).hidden = item !== button;
    }
  });
}
// Return focus to the picker after clearing the file.
$("clear-file").addEventListener("click", () => { chooseFile(null); $("file").focus(); });
// Treat the file picker's selected file as the current upload input.
$("file").addEventListener("change", event => chooseFile(event.target.files[0]));
for (const kind of ["file", "url"]) {
  // File selection resets the intake separately, including repeat selections.
  $(kind + "-form").addEventListener("input", event => {
    if (event.target !== $("file")) resetIntake(kind);
  });
  // Submit through the local API without navigating away from the session.
  $(kind + "-form").addEventListener("submit", event => { event.preventDefault(); submit(kind, $(kind + "-submit")); });
}
// Accept a drag over the upload area and show drop feedback.
for (const name of ["dragenter", "dragover"]) $("dropzone").addEventListener(name, event => { event.preventDefault(); $("dropzone").classList.add("dragging"); });
// Clear the drop feedback when the drag ends or leaves the upload area.
for (const name of ["dragleave", "drop"]) $("dropzone").addEventListener(name, event => { event.preventDefault(); $("dropzone").classList.remove("dragging"); });
// Accept exactly one dropped file as the upload input.
$("dropzone").addEventListener("drop", event => {
  if ($("file").disabled) return;
  const files = event.dataTransfer.files;
  chooseFile(files.length === 1 ? files[0] : null);
  if (files.length !== 1) {
    $("file-receipt").textContent = "ファイルを1つ選択してください。";
    $("file-receipt").classList.add("error");
  }
});
// Prevent an accidental drop outside the picker from opening an unchecked file.
for (const name of ["dragover", "drop"]) document.addEventListener(name, event => {
  if (event.dataTransfer.types.includes("Files")) event.preventDefault();
});
// Drop pagination tied to a previous filter or submission.
function resetPage(state) {
  filter = state;
  for (const button of $("filter").children) button.setAttribute("aria-pressed", String(button.value === state));
  cursors = [""]; requestedPage = pageIndex = 0; nextCursor = "";
  listSnapshot = "";
  $("jobs").replaceChildren(node("p", "読み込み中…", "empty"));
  $("pagination").hidden = true;
  $("job-count").textContent = "";
}
// Reset the list cursor and reload when the job state filter changes.
for (const button of $("filter").children) button.addEventListener("click", () => {
  if (filter === button.value) return;
  resetPage(button.value);
  selectJob(null);
  refresh();
});
// Return to the list even when the selected job is on another page.
$("back").addEventListener("click", () => {
  const row = $("jobs").querySelector('[aria-current="true"]') || $("jobs-title");
  row.focus();
  row.scrollIntoView({block: "center"});
});
$("refresh").addEventListener("click", refresh);
// Move to the next jobs page when its cursor is available.
$("next").addEventListener("click", () => { if (nextCursor) { requestedPage = pageIndex + 1; cursors[requestedPage] = nextCursor; refresh(); } });
// Move back using the previous page's cursor.
$("previous").addEventListener("click", () => { if (pageIndex) { requestedPage = pageIndex - 1; refresh(); } });
// Close the API session and hide controls that require authentication.
$("logout").addEventListener("click", async () => {
  if (!authenticated) return;
  const pending = api("/ui/logout", {method: "POST"});
  clearSession();
  message("接続を終了しています。");
  try {
    const result = await pending;
    if (result?.signed_out !== true) throw new Error("終了の応答を確認できませんでした。");
    message("接続を終了しました。再接続するには最初と同じ方法で dejima を開き直してください。");
  } catch (error) {
    if (error.status === 401) requireAuthentication();
    else message("サービス側の接続終了を確認できませんでした。 / " + reasonText(error.message), true);
  }
});

// Establish the browser session and load the initial interface state.
(async () => {
  try {
    if (bootstrapToken) {
      const auth = await api("/ui/session", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({token: bootstrapToken})});
      sessionToken = auth.session; sessionStorage.setItem("filegate-session", sessionToken);
    }
    bootstrapToken = "";
    const health = await api("/v1/health");
    releaseEnabled = health.release_enabled === true;
    authenticated = true; $("application").hidden = false; $("connection").hidden = false;
    message("");
    await refresh();
  } catch (error) {
    bootstrapToken = "";
    if (error.status !== 401) message("接続の初期化に失敗しました。 / " + reasonText(error.message), true);
  }
})();
// Poll while the interface is visible.
setInterval(() => { if (!document.hidden && !refreshing) refresh(); }, 3000);
