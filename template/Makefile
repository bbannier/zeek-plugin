.PHONY: dist test clean

dist:
	@cargo xtask

test: dist
	@btest -dj testing/

clean:
	@rm -rf dist
