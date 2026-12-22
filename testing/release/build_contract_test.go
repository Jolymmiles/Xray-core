package release

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/scanner"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Every shipped or release-tested binary is built with Go 1.27.5. Builds no
// longer pass -tags http2legacy (docs/FORK.md): x/net wraps net/http for
// HTTP/2 since Go 1.27, as in upstream builds, and since v0.60.0 its client
// shares one pending dial again while a TLS handshake hangs, which the tag
// was added for (XTLS/Xray-core#6797). Every workflow job that runs go sets
// it up from go.mod, go.mod names no other toolchain, and nothing that builds
// or gates a release sets GOTOOLCHAIN.
func TestReleaseBuildsUseGo1275(t *testing.T) {
	root := repositoryRoot(t)
	for _, check := range []struct {
		path     string
		required []string
	}{
		{"go.mod", []string{"\ngo 1.27.5\n"}},
		{".github/workflows/test.yml", []string{"check-vet:", "run: go vet ./..."}},
		{".github/docker/Dockerfile", []string{"golang:1.27.5 "}},
		{".github/docker/Dockerfile.usa", []string{"golang:1.27.5 "}},
	} {
		assertFileContains(t, filepath.Join(root, filepath.FromSlash(check.path)), check.required)
	}
	var module struct{ Toolchain string }
	edit := exec.Command("go", "mod", "edit", "-json")
	edit.Dir = root
	output, err := edit.Output()
	if err != nil {
		t.Fatalf("go mod edit -json: %v", err)
	}
	if err := json.Unmarshal(output, &module); err != nil {
		t.Fatal(err)
	}
	if module.Toolchain != "" {
		t.Errorf("go.mod names toolchain %s, want only its go version", module.Toolchain)
	}
	for _, found := range goStringsNaming(t, root, "GOTOOLCHAIN") {
		t.Errorf("%s sets GOTOOLCHAIN for a child go command", found)
	}
	for _, path := range buildFiles(t, root) {
		lines := strings.Split(string(readFile(t, filepath.Join(root, filepath.FromSlash(path)))), "\n")
		for i, line := range lines {
			if strings.Contains(line, "GOTOOLCHAIN") {
				t.Errorf("%s:%d sets GOTOOLCHAIN: %s", path, i+1, strings.TrimSpace(line))
			}
			if strings.Contains(line, "go-version:") {
				t.Errorf("%s:%d sets a Go version instead of go.mod's: %s", path, i+1, strings.TrimSpace(line))
			}
		}
		if isWorkflow(path) {
			for _, job := range workflowJobs(lines, newGoDetector(root)) {
				if job.runsGo && (!job.setsUpGoFromMod || job.goBeforeSetup) {
					t.Errorf("%s: job %s runs go without an unconditional actions/setup-go step, with go-version-file: go.mod, before it", path, job.name)
				}
			}
		}
	}
}

type workflowJob struct {
	name                                   string
	runsGo, setsUpGoFromMod, goBeforeSetup bool
}

// An active setup-go step, not a comment, and a go-version-file that is
// go.mod itself, not another file that ends with it.
var (
	jobKey           = regexp.MustCompile(`^  ([A-Za-z0-9_-]+):\s*$`)
	stepStart        = regexp.MustCompile(`^\s*- `)
	setupGoStep      = regexp.MustCompile(`^\s*(- )?uses:\s*actions/setup-go@`)
	goVersionFromMod = regexp.MustCompile(`^\s*go-version-file:\s*['"]?go\.mod['"]?\s*(#.*)?$`)
)

var (
	shellShebang = regexp.MustCompile(`^#!.*\b(?:ba|da|z)?sh\b`)
	goBuildLine  = regexp.MustCompile(`(?m)^//go:build .*$`)
	buildTag     = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_.]*`)
	tagsFlag     = regexp.MustCompile(`(?:^|[\s'"=])-tags(?:=|\s+)(?:'([^']*)'|"([^"]*)"|([^\s'"]+))`)
	shellValue   = regexp.MustCompile(`\$\{[^}]*\}|\$\w+`)
)

// goCommand is a go subcommand, after an optional -C <dir> that changes
// directory first: go -C .interop/sing-box build is a build.
var goCommand = regexp.MustCompile(`\bgo(?:\s+-C(?:\s+|=)\S+)?\s+(?:build|clean|doc|env|fix|fmt|generate|get|install|list|mod|run|test|tool|version|vet|work)\b`)

// scriptPath is a shell script a line runs or names, relative to the
// checkout root as workflow steps and the release scripts call them.
var scriptPath = regexp.MustCompile(`(?:^|[\s;&|(=])(?:\./)?((?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.sh)\b`)

// goDetector tells whether a workflow line runs go, itself or through a
// script of the checkout that does, directly or through another script.
type goDetector struct {
	root    string
	scripts map[string]bool
}

func newGoDetector(root string) *goDetector {
	return &goDetector{root: root, scripts: map[string]bool{}}
}

func (d *goDetector) runsGo(line string) bool {
	if goCommand.MatchString(line) {
		return true
	}
	for _, match := range scriptPath.FindAllStringSubmatch(line, -1) {
		if d.scriptRunsGo(filepath.ToSlash(filepath.Clean(match[1]))) {
			return true
		}
	}
	return false
}

// scriptRunsGo reads a script once; a script that calls itself back, or a
// path that is not a file of the checkout, runs no go by itself.
func (d *goDetector) scriptRunsGo(path string) bool {
	if runs, seen := d.scripts[path]; seen {
		return runs
	}
	d.scripts[path] = false
	content, err := os.ReadFile(filepath.Join(d.root, filepath.FromSlash(path)))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(content), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if d.runsGo(line) {
			d.scripts[path] = true
			return true
		}
	}
	return false
}

// workflowJobs splits a workflow's jobs section by its two-space job keys
// and each job into its steps.
func workflowJobs(lines []string, detector *goDetector) []workflowJob {
	var jobs []workflowJob
	var step []string
	flush := func() {
		if len(jobs) > 0 && len(step) > 0 {
			applyWorkflowStep(&jobs[len(jobs)-1], step, detector)
		}
		step = nil
	}
	inJobs := false
	for _, line := range lines {
		if strings.HasPrefix(line, "jobs:") {
			inJobs = true
			continue
		}
		if !inJobs || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if match := jobKey.FindStringSubmatch(line); match != nil {
			flush()
			jobs = append(jobs, workflowJob{name: match[1]})
			continue
		}
		if stepStart.MatchString(line) {
			flush()
		}
		step = append(step, line)
	}
	flush()
	return jobs
}

// applyWorkflowStep records what one step does for its job. Only a setup-go
// step that always runs counts, with go-version-file: go.mod under its
// with key, and only before the job's first go command.
func applyWorkflowStep(job *workflowJob, step []string, detector *goDetector) {
	isSetup := false
	for _, line := range step {
		if setupGoStep.MatchString(line) {
			isSetup = true
		}
	}
	if !isSetup {
		for _, line := range step {
			if detector.runsGo(line) {
				job.runsGo = true
				if !job.setsUpGoFromMod {
					job.goBeforeSetup = true
				}
			}
		}
		return
	}
	keyIndent := strings.Index(step[0], "- ") + 2
	if keyIndent < 2 {
		keyIndent = len(step[0]) - len(strings.TrimLeft(step[0], " "))
	}
	stepKey := func(line string) (string, bool) {
		if len(line) <= keyIndent || strings.TrimSpace(line[:keyIndent]) != "" && strings.TrimSpace(line[:keyIndent]) != "-" {
			return "", false
		}
		if line[keyIndent] == ' ' {
			return "", false
		}
		return line[keyIndent:], true
	}
	inWith := false
	for _, line := range step {
		if key, ok := stepKey(line); ok {
			if strings.HasPrefix(key, "if:") {
				return // a conditional setup may not run
			}
			inWith = strings.HasPrefix(key, "with:")
			continue
		}
		if inWith && goVersionFromMod.MatchString(line) {
			job.setsUpGoFromMod = true
		}
	}
}

// x/net v0.60.0 is the first whose wrapped HTTP/2 client coalesces the dials
// of requests that wait on one hung TLS handshake (XTLS/Xray-core#6797). XHTTP
// no longer depends on it: its client runs on common/http2 since 58d5fcd6.
// The x/net HTTP/2 clients that remain and dial through its pool wrap
// net/http: DoH, geodata downloads, REALITY's spider and ECH config fetches.
// H2MUX and the HTTP proxy client hand x/net a connection they dialed
// themselves (NewClientConn), so the pool never dials for them. With an older
// x/net each pooled client could dial once per request waiting on a hung
// handshake; no behavioral test covers that burst on them, so this floor
// is their only guard. The module checked is
// the one the build selects, a replace directive included, and it must be
// golang.org/x/net itself at a release, not a prerelease, of v0.60.0 or later.
func TestXNetCoalescesHTTP2Dials(t *testing.T) {
	command := exec.Command("go", "list", "-m", "-json", "golang.org/x/net")
	command.Dir = repositoryRoot(t)
	output, err := command.Output()
	if err != nil {
		t.Fatalf("go list golang.org/x/net: %v", err)
	}
	var selected struct {
		Version string
		Replace *struct{ Path, Version string }
	}
	if err := json.Unmarshal(output, &selected); err != nil {
		t.Fatal(err)
	}
	version := selected.Version
	if selected.Replace != nil {
		if selected.Replace.Path != "golang.org/x/net" {
			t.Fatalf("the build replaces golang.org/x/net with %s, want golang.org/x/net itself", selected.Replace.Path)
		}
		version = selected.Replace.Version
	}
	match := regexp.MustCompile(`^v0\.(\d+)\.(\d+)$`).FindStringSubmatch(version)
	if match == nil {
		t.Fatalf("the build selects golang.org/x/net %q, want a release v0.60.0 or later, which coalesces the dials of the x/net HTTP/2 clients (DoH, geodata, REALITY spider, ECH) while a handshake hangs", version)
	}
	if minor, _ := strconv.Atoi(match[1]); minor < 60 {
		t.Fatalf("the build selects golang.org/x/net %s, want v0.60.0 or later, which coalesces the dials of the x/net HTTP/2 clients (DoH, geodata, REALITY spider, ECH) while a handshake hangs", version)
	}
}

// Nothing that builds, tests or gates a release passes the http2legacy tag:
// no workflow, Dockerfile or script names it, and no Go source names it in a
// string, which is how the process tests pass flags to the go build of the
// Xray binary they run. Binaries of one release use one HTTP/2 stack and one
// client fingerprint, and the gates test that stack.
func TestShippedBuildsUseOneHTTP2Stack(t *testing.T) {
	root := repositoryRoot(t)
	for _, path := range buildFiles(t, root) {
		for number, line := range strings.Split(string(readFile(t, filepath.Join(root, filepath.FromSlash(path)))), "\n") {
			if strings.Contains(line, "http2legacy") {
				t.Errorf("%s:%d passes the http2legacy tag: %s", path, number+1, strings.TrimSpace(line))
			}
		}
	}
	for _, found := range goStringsNaming(t, root, "http2legacy") {
		t.Errorf("%s names the http2legacy tag in a string", found)
	}
}

// A build or test command names only build tags that a source file of the
// repository tests for: a tag whose files are gone changes nothing and hides
// that the command no longer does what it says.
func TestBuildFilesPassOnlyTagsTheSourcesUse(t *testing.T) {
	root := repositoryRoot(t)
	used := make(map[string]bool)
	for _, path := range trackedFiles(t, root) {
		if !strings.HasSuffix(path, ".go") {
			continue
		}
		for _, line := range goBuildLine.FindAllString(string(readFile(t, filepath.Join(root, filepath.FromSlash(path)))), -1) {
			for _, tag := range buildTag.FindAllString(strings.TrimPrefix(line, "//go:build"), -1) {
				used[tag] = true
			}
		}
	}
	scanned := 0
	for _, path := range buildFiles(t, root) {
		for _, command := range passedTags(string(readFile(t, filepath.Join(root, filepath.FromSlash(path))))) {
			scanned++
			for _, tag := range command.tags {
				if !used[tag] {
					t.Errorf("%s:%d passes the build tag %q, which no source file tests for", path, command.line, tag)
				}
			}
		}
	}
	if scanned == 0 {
		t.Fatal("found no -tags flag in a workflow, Dockerfile or script")
	}
}

type taggedCommand struct {
	line int // of the command's end
	tags []string
}

// passedTags returns the literal tags of every -tags flag in a script,
// workflow or Dockerfile, also one in GOFLAGS or on a continuation line. A
// tag that a variable holds is not known here.
func passedTags(content string) []taggedCommand {
	var commands []taggedCommand
	command := ""
	for number, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if start, continued := strings.CutSuffix(line, "\\"); continued {
			command += start
			continue
		}
		command += line
		if !strings.Contains(command, "sing-box build") { // the tags of another repository
			for _, match := range tagsFlag.FindAllStringSubmatch(command, -1) {
				tags := shellValue.ReplaceAllString(strings.Join(match[1:], " "), " ")
				commands = append(commands, taggedCommand{number + 1, buildTag.FindAllString(tags, -1)})
			}
		}
		command = ""
	}
	return commands
}

func TestPassedTags(t *testing.T) {
	for script, want := range map[string]string{
		"go build -tags one,two ./...":                 "one two",
		"go test -tags 'one two' ./...":                "one two",
		"go vet -tags=\"one\" ./...":                   "one",
		"GOFLAGS=-tags=one go build":                   "one",
		"  GOFLAGS: '-trimpath -tags=one'":             "one",
		"ENV GOFLAGS=\"-tags=one\"":                    "one",
		"-tags=one":                                    "one",
		"go test -v \\\n  -tags \\\n  one \\\n  ./...": "one",
		"go build -tags \"$TAGS ${MORE:-x} one\"":      "one",
		"go build -tags $TAGS":                         "",
		"  # go build -tags one":                       "",
		"go -C .interop/sing-box build -tags one":      "",
	} {
		var got []string
		for _, command := range passedTags(script) {
			got = append(got, command.tags...)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q passes the tags %q, want %q", script, got, want)
		}
	}
}

// goStringsNaming returns, as path:line: literal, the string literals of the
// tracked Go sources outside third_party and the fixtures that contain word:
// the process tests pass flags and environment to the go build of the Xray
// binary they run in such strings.
func goStringsNaming(t *testing.T, root, word string) []string {
	t.Helper()
	var found []string
	for _, path := range trackedFiles(t, root) {
		if !strings.HasSuffix(path, ".go") || strings.HasPrefix(path, "third_party/") || stringFixtureFiles[path] {
			continue
		}
		content := readFile(t, filepath.Join(root, filepath.FromSlash(path)))
		if !bytes.Contains(content, []byte(word)) {
			continue
		}
		var source scanner.Scanner
		files := token.NewFileSet()
		file := files.AddFile(path, files.Base(), len(content))
		source.Init(file, content, nil, 0)
		for {
			position, kind, literal := source.Scan()
			if kind == token.EOF {
				break
			}
			if kind == token.STRING && strings.Contains(literal, word) {
				found = append(found, fmt.Sprintf("%s:%d: %s", path, files.Position(position).Line, literal))
			}
		}
	}
	return found
}

// stringFixtureFiles hold the tag's name as test data, not as a flag.
var stringFixtureFiles = map[string]bool{
	"testing/release/agents_doc_test.go":     true, // path parser fixtures
	"testing/release/build_contract_test.go": true, // this test
}

// buildFiles are the tracked workflows, Dockerfiles and shell scripts. A
// script without an extension is known by its shebang line.
func buildFiles(t *testing.T, root string) []string {
	t.Helper()
	var paths []string
	for _, path := range trackedFiles(t, root) {
		base := filepath.Base(path)
		switch {
		case strings.HasPrefix(path, "third_party/"):
		case isWorkflow(path), strings.HasPrefix(base, "Dockerfile"), strings.HasSuffix(path, ".sh"),
			filepath.Ext(path) == "" && isShellScript(t, filepath.Join(root, filepath.FromSlash(path))):
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		t.Fatal("found no workflow, Dockerfile or script")
	}
	return paths
}

func isShellScript(t *testing.T, path string) bool {
	t.Helper()
	line, _, _ := strings.Cut(string(readFile(t, path)), "\n")
	return shellShebang.MatchString(line)
}

func isWorkflow(path string) bool {
	return strings.HasPrefix(path, ".github/workflows/") && (strings.HasSuffix(path, ".yml") || strings.HasSuffix(path, ".yaml"))
}

// trackedFiles lists the files git tracks plus the untracked files it does not
// ignore, as slash-separated paths relative to root.
func trackedFiles(t *testing.T, root string) []string {
	t.Helper()
	command := exec.Command("git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	output, err := command.Output()
	if err != nil {
		t.Fatalf("list tracked files: %v", err)
	}
	var paths []string
	for _, path := range strings.Split(string(output), "\x00") {
		if path != "" {
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(path))); err == nil {
				paths = append(paths, path)
			}
		}
	}
	return paths
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return content
}
