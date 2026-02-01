package main

import (
	"fmt"
	"os"

	ichk "github.com/takanoriyanagitani/go-import-checker-regexp"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/singlechecker"
)

func Must[T any](t T, e error) T {
	if nil != e {
		panic(e)
	}
	return t
}

func main() {
	var allowPatternStrLocal string
	var denyPatternStrLocal string

	analyzer := &analysis.Analyzer{
		Name: "import_checker_regexp",
		Doc:  "Checks the import specs using regexp",
		Run: func(pass *analysis.Pass) (interface{}, error) {
			// Enforce exclusivity check here, after flags are parsed
			if 0 < len(allowPatternStrLocal) && 0 < len(denyPatternStrLocal) {
				fmt.Fprintf(os.Stderr, "Error: Cannot use both -allow-import-pattern and -deny-import-pattern simultaneously.\n")
				os.Exit(1)
			}

			var rawReporter ichk.RawRunner
			switch {
			case 0 < len(allowPatternStrLocal):
				var allowConfig ichk.AllowConfig = ichk.AllowConfigEmpty.WithPathPattern(
					Must(ichk.RawPattern(allowPatternStrLocal).ToPattern()),
				)
				rawReporter = allowConfig.ToRawReporter()
			case 0 < len(denyPatternStrLocal):
				var denyConfig ichk.DenyConfig = ichk.DenyConfigEmpty.WithPathPattern(
					Must(ichk.RawPattern(denyPatternStrLocal).ToPattern()),
				)
				rawReporter = denyConfig.ToRawReporter()
			default:
				// Default deny pattern if neither allow nor deny is specified
				var denyConfig ichk.DenyConfig = ichk.DenyConfigEmpty.WithPathPattern(
					Must(ichk.RawPattern("unsafe").ToPattern()),
				)
				rawReporter = denyConfig.ToRawReporter()
			}

			return rawReporter(pass)
		},
	}

	analyzer.Flags.StringVar(
		&allowPatternStrLocal,
		"allow-import-pattern",
		"",
		"allow import pattern (regular expression)",
	)

	analyzer.Flags.StringVar(
		&denyPatternStrLocal,
		"deny-import-pattern",
		"",
		"deny import pattern (regular expression)",
	)

	singlechecker.Main(analyzer)
}
