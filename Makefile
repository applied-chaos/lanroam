BORINGTUN = wg/target/release/libboringtun.a

# CARGO_TARGET (for example x86_64-apple-darwin) cross-builds the library and copies it to $(BORINGTUN).
.PHONY: boringtun
boringtun: $(BORINGTUN)

$(BORINGTUN): wg/Cargo.toml wg/Cargo.lock
	MACOSX_DEPLOYMENT_TARGET=15.0 cargo build --release --locked --manifest-path wg/Cargo.toml -p boringtun $(if $(CARGO_TARGET),--target $(CARGO_TARGET))
	$(if $(CARGO_TARGET),mkdir -p $(dir $@) && cp wg/target/$(CARGO_TARGET)/release/libboringtun.a $@)
