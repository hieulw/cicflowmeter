.PHONY: install clean release-minor release-patch publish

install:
	@uv sync

clean:
	rm -rf -- build dist

release-minor:
	@uv version --bump minor
	@git tag -a v$(shell uv version --short)

release-patch:
	@uv version --bump patch
	@git tag -a v$(shell uv version --short)

publish: clean
	@uv build
	@uv publish
