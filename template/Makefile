.PHONY: dist test

dist:
	@cargo xtask

test: dist
	@btest -dj testing/
