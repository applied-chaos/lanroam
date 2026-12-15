BORINGTUN = wg/target/release/libboringtun.a

.PHONY: boringtun
boringtun: $(BORINGTUN)

$(BORINGTUN): wg/Cargo.toml wg/Cargo.lock
	MACOSX_DEPLOYMENT_TARGET=15.0 cargo build --release --locked --manifest-path wg/Cargo.toml -p boringtun
