package cli

import (
	"fmt"
	"io"

	"codemeld.dev/codemeld/internal/sessionreport"

	ucli "github.com/urfave/cli/v3"
)

func runSessionsSummary(args []string, asJSON bool, stdout, stderr io.Writer) error {
	target, err := singleTarget(args, "summary")
	if err != nil {
		return err
	}
	path, sess, err := resolveSession(target, stderr)
	if err != nil {
		return err
	}
	report, err := sessionreport.BuildSummaryReport(path, sess)
	if err != nil {
		return ucli.Exit(fmt.Sprintf("codemeld: sessions summary: %s: %s", path, err), 1)
	}
	if asJSON {
		return sessionreport.RenderJSON(stdout, report)
	}
	sessionreport.RenderSummaryHuman(stdout, report)
	return nil
}
