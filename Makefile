.PHONY: boundaries conformance-local

boundaries:
	sh verification/check-boundaries.sh

conformance-local:
	bash verification/check-conformance.sh --local
