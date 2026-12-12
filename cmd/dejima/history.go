// Offline history contains observations only, with no paths or download URLs.
package main

import (
	"bufio"
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// history prints the queue even when the verification service is down.
func (t trial) history(out io.Writer) error {
	rows, err := t.entries(false)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	fmt.Fprintln(w, "dejima  DATE              TYPE    BYTES  STATE  DURATION  REASON  ID  SHA256")
	for _, e := range slices.Backward(rows) {
		fmt.Fprintf(w, "%s  %s  %d  %s  %s  %s  %s  %s\n", e.Date(), e.Ext, e.Size, e.State, e.Duration(), e.Detail, e.ID, e.Hash)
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
		return "対象外"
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
	counts := map[string]int{}
	for _, e := range rows {
		counts[e.Status()]++
	}
	var data bytes.Buffer
	page, err := template.New("history").Parse(reportPage)
	if err != nil {
		return err
	}
	if err = page.Execute(&data, struct {
		Rows   []entry
		Counts map[string]int
	}{rows, counts}); err != nil {
		return err
	}
	path := filepath.Join(t.dir, "dejima.html")
	temp := path + ".tmp"
	// Only the collector holds the directory lock, so a leftover file is stale.
	if err = os.Remove(temp); err != nil && !os.IsNotExist(err) {
		return err
	}
	if prev, err := os.ReadFile(path); err == nil && bytes.Equal(prev, data.Bytes()) {
		return nil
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
