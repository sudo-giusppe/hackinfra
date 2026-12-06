.PHONY: artifacts rootfs build run runner test clean

artifacts:
	./scripts/fetch-artifacts.sh

rootfs:
	./scripts/build-rootfs.sh

build:
	cargo build --release

run: artifacts rootfs
	./scripts/spike.sh

runner: build
	./target/release/hackinfra runner

test:
	cargo test --release

clean:
	rm -rf target .artifacts
