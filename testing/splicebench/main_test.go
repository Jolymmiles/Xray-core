package main

import (
	"io"
	"strings"
	"testing"
)

func TestReport(t *testing.T) {
	var out strings.Builder
	in := "main 300 10 0 8 30\npr 50 20 0 9 31\nmain 100 12 2 8 30\nmain 200 11 0 8 30\n"
	if err := report(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"200 [100-300] ms/GiB      11 Mbit/s", "2 failed, 3 rounds", "50 [50-50] ms/GiB"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	// The scanner gives up on the last one, after a good line.
	for _, bad := range []string{"main NaN 0 1 8 30\n", "main 1 2\n", "", "main 300 10 0 8 30\n" + strings.Repeat("x", 1<<17)} {
		if err := report(strings.NewReader(bad), &out); err == nil {
			t.Errorf("%.40q passed for a result", bad)
		}
	}
	reader, full := io.Pipe()
	_ = reader.Close()
	if err := report(strings.NewReader(in), full); err == nil {
		t.Error("a report that could not be written passed")
	}
}
