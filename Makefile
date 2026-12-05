.PHONY: artifacts rootfs build run test-m1 clean

artifacts:
	./scripts/fetch-artifacts.sh

rootfs:
	./scripts/build-rootfs.sh

build:
	cargo build --release

run: artifacts rootfs
	./scripts/spike.sh

test-m1: artifacts rootfs
	./scripts/m1-test.sh

clean:
	rm -rf target .artifacts
