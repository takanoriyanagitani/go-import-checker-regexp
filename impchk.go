package impchk

import (
	"errors"
	"fmt"
	"go/ast"
	"iter"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
)

var (
	ErrNoMatch error = errors.New("no match")
	ErrDenied  error = errors.New("deny string found")
	ErrPassNil error = errors.New("the pass was nil")
)

type Pattern struct{ *regexp.Regexp }

type RawPattern string

func (r RawPattern) ToPattern() (Pattern, error) {
	re, e := regexp.Compile(string(r))
	return Pattern{Regexp: re}, e
}

type StringChecker func(string) (any, error)

type Iter[T any] iter.Seq[T]

func (i Iter[T]) reduce(init T, reducer func(state T, t T) T) T {
	var state T = init
	for t := range i {
		state = reducer(state, t)
	}
	return state
}

func StringCheckerOk(s string) (any, error) { return nil, nil } //nolint:nilnil

func (p Pattern) ToAllowChecker() StringChecker {
	if nil == p.Regexp {
		return StringCheckerOk
	}

	return func(s string) (any, error) {
		var allow bool = p.Regexp.MatchString(s)
		if allow {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: rejected string = %s", ErrNoMatch, s)
	}
}

func (p Pattern) ToDenyChecker() StringChecker {
	if nil == p.Regexp {
		return StringCheckerOk
	}

	return func(haystack string) (any, error) {
		var deny bool = p.Regexp.MatchString(haystack)
		var allow bool = !deny
		if allow {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: rejected string = %s", ErrDenied, haystack)
	}
}

type RawRunner = func(*analysis.Pass) (any, error)

type FileReporter func(*analysis.Pass, *ast.File)

func (f FileReporter) ToRawRunner() RawRunner {
	return func(pass *analysis.Pass) (any, error) {
		var files []*ast.File = pass.Files
		for _, file := range files {
			f(pass, file)
		}
		return nil, nil
	}
}

type ImportsReporter func(*analysis.Pass, []*ast.ImportSpec)

func (i ImportsReporter) ToFileReporter() FileReporter {
	return func(pass *analysis.Pass, file *ast.File) {
		var imports []*ast.ImportSpec = file.Imports
		i(pass, imports)
	}
}

type ImportReporter func(*analysis.Pass, *ast.ImportSpec)

func (i ImportReporter) And(other ImportReporter) ImportReporter {
	return func(pass *analysis.Pass, ispec *ast.ImportSpec) {
		i(pass, ispec)
		other(pass, ispec)
	}
}

func (i ImportReporter) Join(others ...ImportReporter) ImportReporter {
	return Iter[ImportReporter](slices.Values(others)).reduce(
		i,
		func(state ImportReporter, irep ImportReporter) ImportReporter {
			return state.And(irep)
		},
	)
}

func (i ImportReporter) ToImportsReporter() ImportsReporter {
	return func(pass *analysis.Pass, imports []*ast.ImportSpec) {
		for _, imp := range imports {
			i(pass, imp)
		}
	}
}

type DocReporter func(*analysis.Pass, *ast.CommentGroup)

func (d DocReporter) ToImportReporter() ImportReporter {
	return func(pass *analysis.Pass, imp *ast.ImportSpec) {
		d(pass, imp.Doc)
	}
}

type CommentReporter func(*analysis.Pass, *ast.CommentGroup)

func (c CommentReporter) ToImportReporter() ImportReporter {
	return func(pass *analysis.Pass, imp *ast.ImportSpec) {
		c(pass, imp.Comment)
	}
}

func (s StringChecker) ToCommentReporter(cat string, msg string) CommentReporter {
	return func(pass *analysis.Pass, grp *ast.CommentGroup) {
		if grp == nil {
			return
		}
		var comments []*ast.Comment = grp.List
		for _, com := range comments {
			var text string = com.Text
			_, e := s(text)
			if nil != e {
				formattedMsg := fmt.Sprintf("%s: '%s'", msg, text)
				pass.Report(analysis.Diagnostic{
					Pos:            com.Slash,
					End:            0,   // optional
					Category:       cat, // optional
					Message:        formattedMsg,
					SuggestedFixes: nil,
				})
			}
		}
	}
}

type NameReporter func(*analysis.Pass, *ast.Ident)

func (n NameReporter) ToImportReporter() ImportReporter {
	return func(pass *analysis.Pass, imp *ast.ImportSpec) {
		n(pass, imp.Name)
	}
}

func (s StringChecker) ToNameReporter(cat string, msg string) NameReporter {
	return func(pass *analysis.Pass, ident *ast.Ident) {
		if ident == nil {
			return
		}
		var name string = ident.Name
		_, e := s(name)
		if nil != e {
			formattedMsg := fmt.Sprintf("%s: '%s'", msg, name)
			pass.Report(analysis.Diagnostic{
				Pos:            ident.NamePos,
				End:            0,   // optional
				Category:       cat, // optional
				Message:        formattedMsg,
				SuggestedFixes: nil,
			})
		}
	}
}

type PathReporter func(*analysis.Pass, *ast.BasicLit)

func (p PathReporter) ToImportReporter() ImportReporter {
	return func(pass *analysis.Pass, imp *ast.ImportSpec) {
		p(pass, imp.Path)
	}
}

func (s StringChecker) ToPathReporter(cat string, msg string) PathReporter {
	return func(pass *analysis.Pass, lit *ast.BasicLit) {
		if lit == nil {
			return
		}
		var value string = lit.Value
		var trimmed string = strings.Trim(value, `"`)
		_, e := s(trimmed)
		if nil != e {
			formattedMsg := fmt.Sprintf("%s: '%s'", msg, trimmed)
			pass.Report(analysis.Diagnostic{
				Pos:            lit.ValuePos,
				End:            0,   // optional
				Category:       cat, // optional
				Message:        formattedMsg,
				SuggestedFixes: nil,
			})
		}
	}
}

func (s StringChecker) ToDocReporter(cat string, msg string) DocReporter {
	return func(pass *analysis.Pass, grp *ast.CommentGroup) {
		if grp == nil {
			return
		}
		var comments []*ast.Comment = grp.List
		for _, com := range comments {
			var text string = com.Text
			_, e := s(text)
			if nil != e {
				formattedMsg := fmt.Sprintf("%s: '%s'", msg, text)
				pass.Report(analysis.Diagnostic{
					Pos:            com.Slash,
					End:            0,   // optional
					Category:       cat, // optional
					Message:        formattedMsg,
					SuggestedFixes: nil,
				})
			}
		}
	}
}

type AllowConfig struct {
	DocPattern     Pattern
	NamePattern    Pattern
	PathPattern    Pattern
	CommentPattern Pattern
}

func (a AllowConfig) WithDocPattern(pat Pattern) AllowConfig {
	a.DocPattern = pat
	return a
}

func (a AllowConfig) WithNamePattern(pat Pattern) AllowConfig {
	a.NamePattern = pat
	return a
}

func (a AllowConfig) WithPathPattern(pat Pattern) AllowConfig {
	a.PathPattern = pat
	return a
}

func (a AllowConfig) WithCommentPattern(pat Pattern) AllowConfig {
	a.CommentPattern = pat
	return a
}

func (a AllowConfig) ToDocReporter(cat string, msg string) DocReporter {
	var dpat Pattern = a.DocPattern
	var dchk StringChecker = dpat.ToAllowChecker()
	return dchk.ToDocReporter(cat, msg)
}

func (a AllowConfig) ToCommentReporter(cat string, msg string) CommentReporter {
	var cpat Pattern = a.CommentPattern
	var cchk StringChecker = cpat.ToAllowChecker()
	return cchk.ToCommentReporter(cat, msg)
}

func (a AllowConfig) ToNameReporter(cat string, msg string) NameReporter {
	var npat Pattern = a.NamePattern
	var nchk StringChecker = npat.ToAllowChecker()
	return nchk.ToNameReporter(cat, msg)
}

func (a AllowConfig) ToPathReporter(cat string, msg string) PathReporter {
	var ppat Pattern = a.PathPattern
	var pchk StringChecker = ppat.ToAllowChecker()
	return pchk.ToPathReporter(cat, msg)
}

func (a AllowConfig) ToImportReporter() ImportReporter {
	var drep DocReporter = a.ToDocReporter("doc-group", "unallowed doc comment found")
	var nrep NameReporter = a.ToNameReporter("name-ident", "unallowed import alias found")
	var prep PathReporter = a.ToPathReporter("path-literal", "unallowed package found")
	var crep CommentReporter = a.ToCommentReporter("comment-group", "unallowed comment found")
	return drep.ToImportReporter().Join(nrep.ToImportReporter(), prep.ToImportReporter(), crep.ToImportReporter())
}

func (a AllowConfig) ToImportsReporter() ImportsReporter {
	return a.ToImportReporter().ToImportsReporter()
}

func (a AllowConfig) ToFileReporter() FileReporter {
	return a.ToImportsReporter().ToFileReporter()
}

func (a AllowConfig) ToRawReporter() RawRunner {
	return a.ToFileReporter().ToRawRunner()
}

type DenyConfig struct {
	DocPattern     Pattern
	NamePattern    Pattern
	PathPattern    Pattern
	CommentPattern Pattern
}

var AllowConfigEmpty AllowConfig //nolint:gochecknoglobals

var DenyConfigEmpty DenyConfig //nolint:gochecknoglobals

func (c DenyConfig) WithDocPattern(pat Pattern) DenyConfig {
	c.DocPattern = pat
	return c
}

func (c DenyConfig) WithNamePattern(pat Pattern) DenyConfig {
	c.NamePattern = pat
	return c
}

func (c DenyConfig) WithPathPattern(pat Pattern) DenyConfig {
	c.PathPattern = pat
	return c
}

func (c DenyConfig) WithCommentPattern(pat Pattern) DenyConfig {
	c.CommentPattern = pat
	return c
}

func (d DenyConfig) ToDocReporter(cat string, msg string) DocReporter {
	var dpat Pattern = d.DocPattern
	var dchk StringChecker = dpat.ToDenyChecker()
	return dchk.ToDocReporter(cat, msg)
}

func (d DenyConfig) ToCommentReporter(cat string, msg string) CommentReporter {
	var cpat Pattern = d.CommentPattern
	var cchk StringChecker = cpat.ToDenyChecker()
	return cchk.ToCommentReporter(cat, msg)
}

func (d DenyConfig) ToNameReporter(cat string, msg string) NameReporter {
	var npat Pattern = d.NamePattern
	var nchk StringChecker = npat.ToDenyChecker()
	return nchk.ToNameReporter(cat, msg)
}

func (d DenyConfig) ToPathReporter(cat string, msg string) PathReporter {
	var ppat Pattern = d.PathPattern
	var pchk StringChecker = ppat.ToDenyChecker()
	return pchk.ToPathReporter(cat, msg)
}

func (d DenyConfig) ToImportReporter() ImportReporter {
	var drep DocReporter = d.ToDocReporter("doc-group", "disallowed doc comment found")
	var nrep NameReporter = d.ToNameReporter("name-ident", "disallowed import alias found")
	var prep PathReporter = d.ToPathReporter("path-literal", "disallowed package found")
	var crep CommentReporter = d.ToCommentReporter("comment-group", "disallowed comment found")
	return drep.ToImportReporter().Join(nrep.ToImportReporter(), prep.ToImportReporter(), crep.ToImportReporter())
}

func (d DenyConfig) ToImportsReporter() ImportsReporter {
	return d.ToImportReporter().ToImportsReporter()
}

func (d DenyConfig) ToFileReporter() FileReporter {
	return d.ToImportsReporter().ToFileReporter()
}

func (d DenyConfig) ToRawReporter() RawRunner {
	return d.ToFileReporter().ToRawRunner()
}
