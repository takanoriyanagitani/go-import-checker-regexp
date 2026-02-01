#!/bin/sh

./cmd/import-checker-regexp/import-checker-regexp \
	-json \
	-deny-import-pattern 'fmt' \
	./... |
	jq
