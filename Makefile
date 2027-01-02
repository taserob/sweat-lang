# The seed was built from the Sweat sources pinned in bootstrap/README.md.
# Override with an independently trusted compiler for a source-only rebuild.
SWEAT_SEED ?= ./sweat
SEED_ARCHIVE = bootstrap/sweat-linux-x86_64.xz
SEED_SHA256 = 3c51743044b0dec8c6ec2c2a159c086b26fd9b8835976a363983f5872585df45
SEED_ARCHIVE_SHA256 = 414dae974dbbe579e78c3290b07d1bbf3d784d328245aeb364c054e40099430c
STAGE1 = build/sweat-stage1
STAGE2 = build/sweat-stage2
STAGE3 = build/sweat-stage3
BROWSER = build/tase-browser
PQC = build/tase-pqc
SGREP = build/sgrep
PIPELINE_APPS = scut spaste ssort suniq shead stail ssed stranslate sxargs \
                sdiff scmp scomm sls stree sstat stee spv sgzip star szstd \
                scurl sget ssha256sum sb3sum sps stopmon sfree syq scsv \
                swatch stime stimeout
EXTRA_CLI_APPS = sbat sfzf sloc ssd smd sproto stoml ssqlite sterm sweat-tools \
                 senv shex sbase sjwt sgit seval
CLI_APPS = sfd sdu sjq sawk swc scat $(PIPELINE_APPS) $(EXTRA_CLI_APPS)
SWEAT_UI = build/sweat-ui-demo
GTK_CAP_SO = examples/tase-browser/native/libtase_browser_gtk_caption.so

.PHONY: all stage0 bootstrap browser pqc sgrep sprof sapi sreq $(CLI_APPS) cli-tools test-cli-tools test-sweat-vcs test-sweat-eval test-sweat-gpu test-sreq sweat-ui smotion sgpu test-sgrep test-sweat-ui test-sweat-motion fuzz test bench bench-rust check-spec agent-dict clean
.PHONY: test-performance test-sawk bench-workloads analytics studio
.PHONY: dev-tools sweat-mcp check-dev-tools pack-stdlib test-charts test-chart-browser

all: bootstrap browser

ifeq ($(SWEAT_SEED),./sweat)
sweat: $(SEED_ARCHIVE) Makefile
	@set -eu; tmp=$$(mktemp ./.sweat-seed.XXXXXXXX); \
	trap 'rm -f "$$tmp"' EXIT; \
	printf '%s  %s\n' "$(SEED_ARCHIVE_SHA256)" "$<" | sha256sum -c -; \
	xz -dc --memlimit-decompress=64MiB "$<" > "$$tmp"; \
	printf '%s  %s\n' "$(SEED_SHA256)" "$$tmp" | sha256sum -c -; \
	chmod 755 "$$tmp"; mv -fT "$$tmp" "$@"

stage0: sweat
	@printf '%s  %s\n' "$(SEED_SHA256)" "./sweat" | sha256sum -c -
else
stage0: $(SWEAT_SEED)
	@test -x "$(SWEAT_SEED)"
endif

bootstrap: $(STAGE3)
	cmp $(STAGE2) $(STAGE3)
	sha256sum $(STAGE2) $(STAGE3)
	@echo "Self-host fixpoint verified: stage2 == stage3"

.DELETE_ON_ERROR:

COMPILER_INPUTS = compiler/sweat.json compiler/src $(wildcard compiler/src/*.swt)

$(STAGE1): $(SWEAT_SEED) $(COMPILER_INPUTS) Makefile | stage0
	mkdir -p build
	"$(SWEAT_SEED)" build compiler --no-cache -o $(STAGE1) --human

$(STAGE2): $(STAGE1) $(COMPILER_INPUTS)
	./$(STAGE1) build compiler --no-cache -o $(STAGE2) --human

$(STAGE3): $(STAGE2) $(COMPILER_INPUTS)
	./$(STAGE2) build compiler --no-cache -o $(STAGE3) --human

$(GTK_CAP_SO): examples/tase-browser/native/gtk_caption_layout.swt $(STAGE2)
	./$(STAGE2) build $< --release --emit-obj --no-cache -o build/gtk_caption_layout.o
	$(LD) -shared -z noexecstack -z relro -z now --build-id=none --strip-all -o $@ build/gtk_caption_layout.o

.PHONY: embed-caption
embed-caption: bootstrap $(GTK_CAP_SO)
	./$(STAGE2) build examples/tase-browser/native/embed.swt --release --forbid-unsafe -o build/embed-caption
	build/embed-caption $(GTK_CAP_SO) > build/caption_image.swt
	cp build/caption_image.swt examples/tase-browser/src/caption_image.swt

browser: bootstrap $(GTK_CAP_SO)
	./$(STAGE2) build examples/tase-browser -o $(BROWSER) --human

pqc: bootstrap
	./$(STAGE2) build examples/tase-pqc -lcrypto -o $(PQC) --human

sgrep: bootstrap
	./$(STAGE2) build apps/sgrep --no-cache --release --strip -o $(SGREP) --human

$(CLI_APPS) sprof sapi: bootstrap
	./$(STAGE2) build apps/$@ --no-cache --release --strip -o build/$@ --human

cli-tools: sgrep sprof sapi $(CLI_APPS)

studio: bootstrap
	./$(STAGE2) studio examples/analytics -o build/studio.html -- examples/analytics/orders.json > build/studio-orders.html

analytics: bootstrap
	./$(STAGE2) build examples/analytics --no-cache --release --strip -o build/analytics --human
	build/analytics examples/analytics/sample.json > build/analytics.html

# Local stdin, filesystem, process and loopback HTTP checks.
.PHONY: test-pipeline-tools bench-pipeline-tools
PIPELINE_TESTS = stream_tools pipeline_tools job_cli compare_cli directory_cli fanout_cli \
                 codec_cli star_cli download_cli hash_cli proc_cli syq_cli scsv_cli

test-pipeline-tools: $(PIPELINE_APPS) swc scat
	python3 tests/test_cli_inventory.py $(PIPELINE_APPS)
	python3 tests/test_external_sort.py
	@set -e; for suite in $(PIPELINE_TESTS); do python3 tests/test_$$suite.py; done

bench-pipeline-tools: $(PIPELINE_APPS) swc scat
	@set -e; for suite in $(PIPELINE_TESTS); do python3 tests/test_$$suite.py --bench; done

test-cli-tools: test-sgrep test-sawk test-sjq test-pipeline-tools test-sweat-vcs test-sweat-eval $(CLI_APPS)
	python3 tests/test_cli_benchmark.py
	python3 tests/test_cli_tools.py
	python3 tests/test_scomm.py
	@set -e; for suite in sbat sfzf sloc ssd smd sproto stoml ssqlite sterm sweat_tools senv shex sbase sjwt \
	  sdiff_fast92 scsv_fast92 star_fast92 hash_zstd_fast92 swc_cli92 ssed_cli92 ssort_cli92; do \
	  python3 tests/test_$$suite.py; \
	done
	python3 tests/test_sjq_cli92.py --binary build/sjq
	python3 tests/test_sgrep_cli92.py --compiler ./$(STAGE2)
	python3 tests/test_count_ascii_words.py --compiler ./$(STAGE2)
	python3 tests/test_delim_project2.py --quick --compiler ./$(STAGE2)
	python3 tests/test_http3_pipeline.py --compiler ./$(STAGE2)
	python3 tests/test_sort_intrinsics.py

test-sweat-vcs: sgit
	./$(STAGE2) test packages/sweat-vcs --check-leaks --human
	./$(STAGE2) safety-audit packages/sweat-vcs --strict
	./$(STAGE2) safety-audit apps/sgit --strict
	python3 tests/test_sweat_vcs_e2e.py

test-sweat-eval: seval sgit
	./$(STAGE2) test packages/sweat-eval --check-leaks --human
	./$(STAGE2) safety-audit packages/sweat-eval --strict
	./$(STAGE2) safety-audit apps/seval --strict
	python3 tests/test_sweat_eval_e2e.py

sgpu: bootstrap
	./$(STAGE2) build apps/sgpu --no-cache --release --strip --features vulkan --link-c -o build/sgpu --human

test-sweat-gpu: sgpu
	./$(STAGE2) test packages/sweat-gpu --check-leaks --human
	./$(STAGE2) safety-audit apps/sgpu --strict
	python3 tests/test_sweat_gpu_e2e.py

sreq: bootstrap
	./$(STAGE2) build apps/sreq --no-cache --release --strip --forbid-unsafe -o build/sreq --human

test-sreq: sreq
	./$(STAGE2) test apps/sreq --check-leaks --human
	./$(STAGE2) safety-audit apps/sreq --strict
	python3 tests/test_sreq.py

.PHONY: test-sjq
test-sjq: sjq
	python3 tests/test_sjq_groups.py
	python3 tests/test_sjq_projection.py

test-sawk: bootstrap
	python3 tests/test_sawk_predicates.py --compiler ./$(STAGE2)
	python3 tests/test_sawk_numbers.py --compiler ./$(STAGE2)
	python3 tests/test_sawk_reduce.py --compiler ./$(STAGE2)
	python3 tests/test_sawk_substitution.py --compiler ./$(STAGE2)

sweat-ui: bootstrap
	./$(STAGE2) build packages/sweat-ui --no-cache --release --strip -o $(SWEAT_UI) --human

smotion: bootstrap
	./$(STAGE2) build apps/smotion --no-cache --release --link-c -o build/smotion --human

.PHONY: spack test-spack bench-spack test-ios
spack: bootstrap
	./$(STAGE2) build apps/spack --no-cache --release --strip -o build/spack --human

test-spack: spack
	./$(STAGE2) test apps/spack --human
	python3 tests/test_spack.py build/spack

bench-spack: spack
	python3 tests/bench_spack.py

test-ios: bootstrap
	python3 tests/test_ios_targets.py --compiler ./$(STAGE2)

test-sweat-motion: smotion
	./$(STAGE2) test packages/sweat-motion --link-c --human

test-sgrep: sgrep
	python3 tests/test_sgrep.py --compiler ./$(STAGE2) --no-build
	python3 tests/test_sgrep_fast.py --compiler ./$(STAGE2)

test-sweat-ui: sweat-ui
	python3 tests/test_sweat_ui.py --compiler ./$(STAGE2)

fuzz: bootstrap
	python3 tests/fuzz_compiler.py --compiler ./$(STAGE2)

check-spec:
	python3 tests/check_spec.py

DEV_TOOLS = build/gen-agent-dict build/sweat-mcp build/sweat-audit build/sweat-install build/gen-studio \
	build/spirv-to-sweat build/swt_to_stdlib build/gen-unicode build/gen-tables

dev-tools: $(DEV_TOOLS)

build/gen-agent-dict: tools/agent-dict tools/agent-dict/sweat.json $(wildcard tools/agent-dict/src/*.swt)
build/sweat-mcp: tools/sweat-mcp tools/sweat-mcp/sweat.json $(wildcard tools/sweat-mcp/src/*.swt)
build/sweat-install: tools/sweat-install.swt
build/sweat-audit: tools/sweat_audit tools/sweat_audit/sweat.json $(wildcard tools/sweat_audit/src/*.swt)
build/gen-studio: tools/gen-studio tools/gen-studio/sweat.json $(wildcard tools/gen-studio/src/*.swt) packages/charts/sweat.json $(wildcard packages/charts/src/*.swt)
build/spirv-to-sweat: tools/spirv_to_sweat.swt
build/swt_to_stdlib: tools/swt_to_stdlib.swt
build/gen-unicode: tools/gen_unicode_tables.swt
build/gen-tables: apps/sgrep/tools/gen_tables.swt

$(DEV_TOOLS): $(STAGE2)
	./$(STAGE2) build $(firstword $(filter-out $(STAGE2),$^)) --release --strip --no-cache --forbid-unsafe -o $@ --human

sweat-mcp: build/sweat-mcp build/gen-agent-dict

.PHONY: bench-development
bench-development: bootstrap sweat-mcp
	python3 tests/bench_development.py

STDPACK_SOURCES = compiler/native/stdpack/sweat.json $(wildcard compiler/native/stdpack/src/*.swt)
NATIVE_PACK_SOURCES = compiler/native/sweat.json $(wildcard compiler/native/src/*.swt) $(STDPACK_SOURCES)

build/pack-stdlib: tools/pack-stdlib/sweat.json tools/pack-stdlib/src/main.swt $(STDPACK_SOURCES) $(STAGE2)
	./$(STAGE2) build tools/pack-stdlib --release --strip --no-cache --forbid-unsafe -o $@ --human

build/gen-stdlib-index: tools/gen-tables/sweat.json $(wildcard tools/gen-tables/src/*.swt) $(STDPACK_SOURCES) $(STAGE2)
	./$(STAGE2) build tools/gen-tables --release --strip --no-cache --forbid-unsafe -o $@ --human

pack-stdlib: build/pack-stdlib build/gen-stdlib-index
	build/pack-stdlib
	build/gen-stdlib-index

agent-dict: build/gen-agent-dict
	build/gen-agent-dict

check-dev-tools: dev-tools build/pack-stdlib build/gen-stdlib-index
	build/pack-stdlib --check
	build/gen-stdlib-index --check
	build/gen-agent-dict --check
	build/gen-studio --check
	python3 tests/test_dev_tools.py
	python3 tests/check_doc_examples.py --compiler ./$(STAGE2)
	python3 tests/test_agent_workflows.py
	python3 tests/test_sdk_parity.py
	python3 tests/test_sdk_linux_elf.py

test-chart-browser: analytics
	node tests/test_chart_browser.mjs

test-charts: bootstrap
	python3 tests/test_charts.py --compiler ./$(STAGE2)
	python3 tests/test_charts_stats.py --compiler ./$(STAGE2)
	python3 tests/test_chart_input.py --compiler ./$(STAGE2)
	python3 tests/test_chart_ndjson.py --compiler ./$(STAGE2)
	python3 tests/test_chart_postgres.py --compiler ./$(STAGE2)
	python3 tests/test_chart_columnar.py --compiler ./$(STAGE2)

# Opt-in comparisons use locally installed Go and Rust toolchains.
.PHONY: bench-stdlib
bench-stdlib: bootstrap
	python3 tests/test_native_collections.py --compiler ./$(STAGE2)
	python3 tests/bench_sort.py --compiler ./$(STAGE2)
	python3 tests/bench_rank.py --compiler ./$(STAGE2)
	python3 tests/bench_records.py --compiler ./$(STAGE2)
	python3 tests/test_ascii_whitespace.py --compiler ./$(STAGE2) --rust --benchmark
	python3 tests/test_checked_math.py --compiler ./$(STAGE2) --bench
	python3 tests/test_path_compat.py --compiler ./$(STAGE2) --benchmark
	python3 tests/test_oscillator.py --compiler ./$(STAGE2) --bench
	python3 tests/bench_frustum.py --compiler ./$(STAGE2)

test-performance: bootstrap check-dev-tools
	python3 tests/test_rank.py --compiler ./$(STAGE2)
	python3 tests/test_branch_literals.py --compiler ./$(STAGE2)
	python3 tests/test_records.py --compiler ./$(STAGE2)
	python3 tests/test_checked_math.py --compiler ./$(STAGE2)
	python3 tests/test_signed_updates.py --compiler ./$(STAGE2)
	python3 tests/test_dot_f32.py --compiler ./$(STAGE2)
	python3 tests/test_ascii_whitespace.py --compiler ./$(STAGE2)
	python3 tests/test_native_collections.py --compiler ./$(STAGE2)
	python3 tests/test_caption.py --compiler ./$(STAGE2)
	python3 tests/test_race.py --compiler ./$(STAGE2)
	python3 tests/test_sanitize.py --compiler ./$(STAGE2)
	python3 tests/test_registry.py --compiler ./$(STAGE2)
	python3 tests/test_templates.py --compiler ./$(STAGE2)
	python3 tests/test_dataframe_arrow.py --compiler ./$(STAGE2)
	python3 tests/test_dataframe_ops.py --compiler ./$(STAGE2)
	python3 tests/test_dataframe_parquet.py --compiler ./$(STAGE2)
	python3 tests/test_redis_jobs.py --compiler ./$(STAGE2)
	python3 tests/test_audit.py --compiler ./$(STAGE2)
	python3 tests/test_sapi.py --compiler ./$(STAGE2)
	python3 tests/test_fuzz.py --compiler ./$(STAGE2)
	python3 tests/test_stress.py --compiler ./$(STAGE2)
	python3 tests/test_concurrency_check.py --compiler ./$(STAGE2)
	python3 tests/test_adaptive_pipeline.py --compiler ./$(STAGE2)
	python3 tests/test_dispatch.py --compiler ./$(STAGE2)
	python3 tests/test_service.py --compiler ./$(STAGE2)
	python3 tests/test_redis.py --compiler ./$(STAGE2)
	python3 tests/test_redis_pool.py --compiler ./$(STAGE2)
	python3 tests/test_postgres.py --compiler ./$(STAGE2)
	python3 tests/test_dataframe.py --compiler ./$(STAGE2)
	./$(STAGE2) test packages/vector-search
	python3 tests/test_numeric.py --compiler ./$(STAGE2)
	python3 tests/test_profile.py --compiler ./$(STAGE2)
	$(MAKE) test-charts
	python3 tests/test_concurrency.py --compiler ./$(STAGE2)
	python3 tests/test_http_load.py --compiler ./$(STAGE2)
	python3 tests/test_nested_pool.py --compiler ./$(STAGE2)
	python3 tests/test_scoped_all.py --compiler ./$(STAGE2)
	python3 tests/test_pipeline.py --compiler ./$(STAGE2)
	python3 tests/test_uring.py --compiler ./$(STAGE2)
	python3 tests/test_io_throughput.py --compiler ./$(STAGE2)
	python3 tests/test_memory_pool.py --compiler ./$(STAGE2)
	python3 tests/test_hotloop_opt.py --compiler ./$(STAGE2)
	python3 tests/test_levenshtein.py --compiler ./$(STAGE2) --aarch64
	python3 tests/test_string_borrow.py --compiler ./$(STAGE2)
	python3 tests/test_string_operands.py --compiler ./$(STAGE2)
	python3 tests/test_string_view.py --compiler ./$(STAGE2)
	python3 tests/test_set_operations.py --compiler ./$(STAGE2)
	python3 tests/test_list_pipeline.py --compiler ./$(STAGE2)
	python3 tests/test_frame_metrics.py --compiler ./$(STAGE2)
	python3 tests/test_render_graph.py --compiler ./$(STAGE2)
	python3 tests/test_shader_reload.py --compiler ./$(STAGE2)
	python3 tests/test_sprof.py --compiler ./$(STAGE2)
	SWEAT_AUDIT=build/sweat-audit python3 tests/test_safety_audit.py
	python3 tests/test_bench_workloads.py
	python3 tests/bench_json.py --compiler ./$(STAGE2) --quotes --runs 1
	python3 tests/bench_workloads.py --compiler ./$(STAGE2) --workers 1,4 --runs 1 --warmup 0

bench-workloads: bootstrap
	python3 tests/test_concurrency.py --compiler ./$(STAGE2) --benchmark
	python3 tests/bench_workloads.py --compiler ./$(STAGE2)

# Compiler and SDK regressions also run independently of the larger application suites.
REGRESSION_TESTS = a64_hfa_abi a64_syscall agent_diag_tools alloc_sites allocation_reports allocator_opt api_contracts assert_values \
                   audio_duplex binary_fields binary_network_time bindgen_long_double bloat_crc_dce \
                   bounded_text_read bounded_var_remainder branch_slot_reuse btree_map bufwriter_exclusive \
                   byte_bounds_elision byte_classification byte_distance byte_domain caps carry_lanes cleanup_parity compile_progress \
                   compact_links compress_rattle contextual_inference core_helpers dependency_reuse descriptor_files \
                   disjoint_mut dual_sig65 durable_files dyn_borrows enum_set evidence fiber_intrinsics fibers fixed_decimal fixed_deque fixed_list fixed_stack fmt_multipath fmt_short_eq fresh_results \
                   gap13_e0200_continuation gap13_expr_atoms gap22_contextual_names \
                   gap22_let_else_fields gap26_as_cast_diag gif_encode guarded_index hex_escapes hot_cold_layout http3_qpack http3_streams if_chain_depth \
                   for_prefix_syntax link_receipts list_bulk_opts local_accounts loop_indep masked_simd math_special mldsa65 mldsa65_owner mtls_client mtls_p256_openssl mtls_quic_live par_for par_simd_cross \
                   native_permissions nested_temp_view opt_verify osc_and_gate parallel_map pdf_alpha pgo_twopass process_caps process_launch \
                   pool_move_only property qpack qpack_receiver qpack_sender qualified_names query_impact range_safety regex_captures \
                   register_option relay_transport release_api replay_report scoped_scratch simulation_services stack_depth staged_calls std_kms_typed storage_replay \
                   sweat_ui_clipboard sweat_ui_desktop sweat_ui_render thread_stacks tuple_fields ui_accessibility ui_atspi ui_ax_native ui_cache ui_controls ui_inspect ui_layout ui_layout_cache \
                   ui_buttons ui_damage ui_file_dialog ui_frame_cost ui_native_ci ui_native_window ui_platform_a11y ui_router ui_runner ui_semantics ui_settings ui_settings_atspi ui_settings_clipboard ui_terminal ui_text ui_uia_native ui_uia_windows_smoke \
                   ui_shortcuts ui_studio ui_wayland_wire ui_windows ui_windows_ime \
                   value_syntax verify_and_blame wasm_exports wasm_list_fusion wasm_perf_opt worker_isolation x64_hfa_abi

.PHONY: test-regressions
test-regressions: bootstrap sweat-mcp test-sjq
	./$(STAGE2) test packages/pool --check-leaks --human
	./$(STAGE2) test packages/sweat-ui --check-leaks --human </dev/null
	@set -e; for suite in $(REGRESSION_TESTS); do \
		echo "Running tests/test_$$suite.py"; \
		python3 tests/test_$$suite.py --compiler "$(abspath $(STAGE2))"; \
	done
	SWEAT_BIN="$(abspath $(STAGE2))" python3 tests/test_derive_lengths.py
	SWEAT_BIN="$(abspath $(STAGE2))" python3 tests/test_workspace_symlinks.py
	SWEAT="$(abspath $(STAGE2))" python3 tests/test_silk_core.py
	python3 tests/test_playground.py "$(abspath $(STAGE2))"
	SWEAT_BIN="$(abspath $(STAGE2))" SWEAT_MCP_BIN="$(abspath build/sweat-mcp)" python3 tests/test_mcp_oneshot.py
	SWEAT_BIN="$(abspath $(STAGE2))" SWEAT_MCP_BIN="$(abspath build/sweat-mcp)" python3 tests/test_mcp_byte_budgets.py

test: bootstrap browser test-sgrep sweat-ui check-spec test-performance test-regressions test-sawk check-simulation
	python3 tests/run_stage0_tests.py
	python3 tests/run_selfhost_tests.py --compiler ./$(STAGE2)
	python3 tests/test_lang_core.py --compiler ./$(STAGE2)
	python3 tests/test_short_functions.py --compiler ./$(STAGE2)
	python3 tests/test_dispatch_declarations.py --compiler ./$(STAGE2)
	python3 tests/test_streams.py --compiler ./$(STAGE2)
	python3 tests/test_reductions.py --compiler ./$(STAGE2)
	python3 tests/test_strided_ranges.py --compiler ./$(STAGE2)
	python3 tests/test_integer_membership.py --compiler ./$(STAGE2)
	python3 tests/test_typo_distance.py --compiler ./$(STAGE2)
	python3 tests/test_compiler_text.py --compiler ./$(STAGE2)
	python3 tests/test_diag_bt.py --compiler ./$(STAGE2)
	python3 tests/test_native_layout.py --compiler ./$(STAGE2)
	python3 tests/test_debug_unwind.py --compiler ./$(STAGE2)
	python3 tests/test_entry_abi.py --compiler ./$(STAGE2)
	python3 tests/test_optimized_views.py --compiler ./$(STAGE2)
	python3 tests/test_byte_search.py --compiler ./$(STAGE2)
	python3 tests/test_ordered_bytes.py --compiler ./$(STAGE2)
	python3 tests/test_byte_products.py --compiler ./$(STAGE2)
	python3 tests/test_byte_prefixes.py --compiler ./$(STAGE2)
	python3 tests/test_bounded_tables.py --compiler ./$(STAGE2)
	python3 tests/test_x64_cpu_dispatch.py --compiler ./$(STAGE2)
	python3 tests/test_crypto_tls.py --compiler ./$(STAGE2)
	python3 tests/test_stdlib_sync.py --compiler ./$(STAGE2)
	python3 tests/test_differential.py --compiler ./$(STAGE2)
	python3 tests/test_backends.py --compiler ./$(STAGE2)
	python3 tests/test_tooling_lsp.py --compiler ./$(STAGE2)
	python3 tests/test_lsp_positions.py --compiler ./$(STAGE2)
	python3 tests/test_affected.py --compiler ./$(STAGE2)
	python3 tests/test_affected_reasons.py --compiler ./$(STAGE2)
	python3 tests/test_build_cache.py --compiler ./$(STAGE2)
	python3 tests/test_cas_vcs.py --compiler ./$(STAGE2)
	SWEAT_BIN=./$(STAGE2) python3 tests/test_static_reflection.py
	SWEAT_BIN=./$(STAGE2) python3 tests/test_project_pin.py
	SWEAT_BIN=./$(STAGE2) python3 tests/test_generated_inputs.py
	python3 tests/test_effects_meta.py --compiler ./$(STAGE2)
	python3 tests/test_realtime.py --compiler ./$(STAGE2)
	python3 tests/test_opt_regalloc.py --compiler ./$(STAGE2)
	python3 tests/test_loop_end_hoist.py --compiler ./$(STAGE2)
	python3 tests/test_range_loops_opt.py --compiler ./$(STAGE2)
	python3 tests/test_frame_lifetime.py --compiler ./$(STAGE2)
	python3 tests/test_index_codegen.py --compiler ./$(STAGE2)
	python3 tests/test_index_methods.py --compiler ./$(STAGE2)
	python3 tests/test_operator_chains.py --compiler ./$(STAGE2)
	python3 tests/test_recursive_arrays.py --compiler ./$(STAGE2)
	python3 tests/test_loop_simd.py --compiler ./$(STAGE2)
	python3 tests/test_fixed_f64.py --compiler ./$(STAGE2)
	python3 tests/test_packed_i32.py --compiler ./$(STAGE2)
	python3 tests/test_copy_bytes.py --compiler ./$(STAGE2)
	python3 tests/test_mem_scan.py --compiler ./$(STAGE2)
	python3 tests/test_mem_replace.py --compiler ./$(STAGE2)
	python3 tests/test_fill_alpha.py --compiler ./$(STAGE2)
	python3 tests/test_type_eff_2.py --compiler ./$(STAGE2)
	python3 tests/test_net_server.py --compiler ./$(STAGE2)
	python3 tests/test_target_parity.py --compiler ./$(STAGE2)
	python3 tests/test_android_targets.py --compiler ./$(STAGE2)
	python3 tests/test_ios_targets.py --compiler ./$(STAGE2)
	python3 tests/test_dx_pkg_sec.py --compiler ./$(STAGE2)
	python3 tests/test_security_mem_fuzz.py --compiler ./$(STAGE2)
	python3 tests/test_security_crypto_net.py --compiler ./$(STAGE2)
	python3 tests/test_baremetal.py --compiler ./$(STAGE2)
	python3 tests/test_uefi.py --compiler ./$(STAGE2)
	python3 tests/test_sys_efficiency.py --compiler ./$(STAGE2)
	python3 tests/test_t1_linux_sys.py --compiler ./$(STAGE2)
	python3 tests/test_t1_ffi_dlopen.py --compiler ./$(STAGE2)
	python3 tests/test_hotreload.py --compiler ./$(STAGE2)
	python3 tests/test_t1_sec_opt.py --compiler ./$(STAGE2)
	python3 tests/test_t1_ws_ai.py --compiler ./$(STAGE2)
	python3 tests/test_t2_compress.py --compiler ./$(STAGE2)
	python3 tests/test_t2_time_text.py --compiler ./$(STAGE2)
	python3 tests/test_t2_sqlite.py --compiler ./$(STAGE2)
	python3 tests/test_t2_crypto_ser.py --compiler ./$(STAGE2)
	python3 tests/test_t3_wayland_dbus.py --compiler ./$(STAGE2)
	python3 tests/test_t3_media_docs.py --compiler ./$(STAGE2)
	python3 tests/test_std_vecmath.py --compiler ./$(STAGE2)
	python3 tests/test_dsp.py --compiler ./$(STAGE2)
	python3 tests/test_oscillator.py --compiler ./$(STAGE2)
	python3 tests/test_std_audio.py --compiler ./$(STAGE2)
	python3 tests/test_flac.py --compiler ./$(STAGE2)
	python3 tests/test_t3_proto_taseos.py --compiler ./$(STAGE2)
	python3 tests/test_input_rt.py --compiler ./$(STAGE2)
	python3 tests/test_cross_os_gui_pty_sandbox.py
	python3 tests/test_sandbox_linux.py
	python3 tests/test_sweat_ui.py --compiler ./$(STAGE2)
	python3 tests/test_std_kms.py --compiler ./$(STAGE2)
	python3 tests/test_vulkan.py --compiler ./$(STAGE2)
	python3 tests/test_agent_mcp.py
	python3 tests/test_toolchain_overhaul.py --compiler ./$(STAGE2)
	./$(STAGE2) fmt examples/tase-browser --check --human
	./$(STAGE2) fmt examples/tase-pqc --check --human
	./$(STAGE2) fmt examples/tone --check --human
	./$(STAGE2) fmt examples/tase-os/boot --check --human
	./$(STAGE2) fmt examples/tase-os/kernel --check --human
	./$(STAGE2) test examples/tase-browser --human
	python3 tests/test_browser_parity.py $(BROWSER)
	python3 tests/fuzz_compiler.py --compiler ./$(STAGE2)

# All preview and installation steps are local. Only install writes outside build/.
PREFIX ?= $(HOME)/.local
PREVIEW_ARCH ?= x86_64
RELEASE_BASE = sweat-1.3.3
RELEASE = $(RELEASE_BASE)-linux
RELEASE_FILES = $(RELEASE)-x86_64.tar.gz $(RELEASE)-aarch64.tar.gz
RELEASE_SUMS = $(RELEASE).sha256
ifeq ($(WITH_SOURCE),1)
RELEASE_FILES += $(RELEASE_BASE)-source.tar.gz
RELEASE_SUMS = $(RELEASE_BASE).sha256
endif
ifeq ($(WITH_SDK),1)
# All four archives are produced by `make sdk-package SDK_TARGET=<host>`
# (linux-sdk is the Linux-only shortcut). Per docs/RELEASE.md the macOS
# and Windows archives must still be extracted, signed/tested on their
# native host, and repacked before signing; packaging alone does not sign.
RELEASE_FILES += $(RELEASE_BASE)-linux-x86_64-sdk.tar.gz $(RELEASE_BASE)-linux-aarch64-sdk.tar.gz \
	$(RELEASE_BASE)-macos-aarch64.tar.gz $(RELEASE_BASE)-windows-x64.zip
RELEASE_SUMS = $(RELEASE_BASE).sha256
endif
PREVIEW = $(RELEASE)-$(PREVIEW_ARCH)
PREVIEW_PACKAGES = audio-dsp chart-input charts codeccli concurrency-check dataframe dispatch download ecs fibers \
	frame-metrics hashcli jobs kv lineio mcp net-async numeric physics pipeline pool postgres procview property records redis \
	render-graph service shader-reload simulation sql sweat-eval sweat-gpu sweat-motion sweat-train sweat-ui sweat-vcs sweat-web tensor \
	uring vector-search walk window
ifeq ($(PREVIEW_ARCH),x86_64)
PREVIEW_COMPILER = build/sweat
PREVIEW_INSTALLER = build/sweat-install
else ifeq ($(PREVIEW_ARCH),aarch64)
PREVIEW_COMPILER = build/sweat-aarch64
PREVIEW_INSTALLER = build/sweat-install-aarch64
else
$(error PREVIEW_ARCH must be x86_64 or aarch64)
endif

.PHONY: install preview check-preview sweat-native release-native
build/sweat: $(STAGE3) | bootstrap
	./$(STAGE2) build compiler --release --strip --no-cache --human -o $@

build/sweat-aarch64: $(STAGE3) | bootstrap
	./$(STAGE2) build compiler --target aarch64 --release --strip --no-cache --human -o $@

build/pack-native-stdlib: $(NATIVE_PACK_SOURCES) $(STAGE2)
	./$(STAGE2) build compiler/native --release --strip --no-cache --forbid-unsafe --human -o $@

build/sweat-native-pkg/src/core_pack.bin: build/pack-native-stdlib compiler/src/stdlib_pack.swt compiler/src/stdlib_data.swt
	@set -eu; mkdir -p build/sweat-native-pkg/src; \
	printf '{\n  "name": "sweat_native",\n  "version": "$(patsubst sweat-%,%,$(RELEASE_BASE))",\n  "src": "src",\n  "dependencies": {\n    "sweatc": { "path": "../../compiler" }\n  }\n}\n' > build/sweat-native-pkg/sweat.json; \
	printf 'module sweat_native.main\n\nuse sweatc.main_native (native_main)\n\nconst CORE_PACK: Bytes = @embed_bytes("core_pack.bin")\n\nfn main() io -> Unit {\n  native_main(CORE_PACK)\n}\n' > build/sweat-native-pkg/src/main.swt; \
	./build/pack-native-stdlib --root . --out $@

build/sweat-native: $(STAGE3) build/sweat-native-pkg/src/core_pack.bin | bootstrap
	./$(STAGE2) build build/sweat-native-pkg --release --strip --strip-syms --no-cache --human -o $@

build/sweat-native-aarch64: $(STAGE3) build/sweat-native-pkg/src/core_pack.bin | bootstrap
	./$(STAGE2) build build/sweat-native-pkg --target aarch64 --release --opt-size --strip --strip-syms --no-cache --human -o $@

sweat-native: build/sweat-native build/sweat-native-aarch64

release-native: build/sweat-native build/sweat-native-aarch64
	@set -eu; LC_ALL=C; export LC_ALL; \
	for spec in "x86_64:build/sweat-native" "aarch64:build/sweat-native-aarch64"; do \
	  arch="$${spec%%:*}"; bin="$${spec#*:}"; \
	  name="$(RELEASE_BASE)-linux-$${arch}-native"; \
	  tmp=$$(mktemp -d build/.native.XXXXXXXX); \
	  root="$$tmp/$$name"; mkdir -p "$$root/bin"; \
	  install -m 0755 "$$bin" "$$root/bin/sweat"; \
	  sha256sum Makefile compiler/sweat.json compiler/src/*.swt $(NATIVE_PACK_SOURCES) > "$$root/SOURCE.sha256"; \
	  install -m 0644 LICENSE LICENSE-UNICODE.txt TRADEMARK.md SECURITY.md CHANGELOG.md "$$root"; \
	  (cd "$$tmp" && tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
	      --mode='u+rwX,go+rX,go-w' -cf "$$name.tar" "$$name" && gzip -n -9 "$$name.tar" && \
	      sha256sum "$$name.tar.gz" > "$$name.tar.gz.sha256"); \
	  mv -fT "$$tmp/$$name.tar.gz" "build/$$name.tar.gz"; \
	  mv -fT "$$tmp/$$name.tar.gz.sha256" "build/$$name.tar.gz.sha256"; \
	  rm -rf "$$tmp"; \
	  cat "build/$$name.tar.gz.sha256"; \
	done

build/sweat-install-aarch64: tools/sweat-install.swt $(STAGE2)
	./$(STAGE2) build $< --target aarch64 --release --strip --no-cache --forbid-unsafe --human -o $@

install: build/sweat
	@set -eu; dest="$(DESTDIR)$(PREFIX)/bin"; \
	install -d "$$dest"; tmp=$$(mktemp "$$dest/.sweat.XXXXXXXX"); \
	trap 'rm -f "$$tmp"' EXIT; \
	install -m 0755 build/sweat "$$tmp"; \
	mv -fT "$$tmp" "$$dest/sweat"; \
	echo "Installed $$dest/sweat"

preview: $(PREVIEW_COMPILER) $(PREVIEW_INSTALLER) check-dev-tools
	@set -eu; tmp=$$(mktemp -d build/.preview.XXXXXXXX); \
	trap 'rm -rf "$$tmp"' EXIT; \
	root="$$tmp/$(PREVIEW)"; mkdir -p "$$root/bin" "$$root/docs"; \
	install -m 0755 $(PREVIEW_COMPILER) "$$root/bin/sweat"; \
	install -m 0755 $(PREVIEW_INSTALLER) "$$root/bin/sweat-install"; \
	LC_ALL=C; export LC_ALL; \
	sha256sum Makefile compiler/sweat.json compiler/src/*.swt tools/sweat-install.swt > "$$root/SOURCE.sha256"; \
	install -Dm 0644 packages/README.md "$$root/packages/README.md"; \
	for file in packages/fibers/README.md packages/property/README.md packages/simulation/README.md packages/simulation/PROGRESS.md packages/simulation/VIRTUAL_TIME.md \
		packages/simulation/SERVICE_TESTING.md packages/sweat-ui/*.md \
		packages/sweat-ui/bench/sweat.json packages/sweat-ui/bench/src/*.swt \
		packages/sweat-ui/examples/keyed-rows/sweat.json packages/sweat-ui/examples/keyed-rows/src/*.swt \
		packages/sweat-ui/tests/cocoa_ime_smoke/sweat.json packages/sweat-ui/tests/cocoa_ime_smoke/src/*.swt \
		packages/sweat-ui/tests/cocoa_ime_smoke/README.md \
		packages/sweat-ui/tests/native_window_smoke/sweat.json packages/sweat-ui/tests/native_window_smoke/src/*.swt \
		packages/sweat-ui/tests/native_window_smoke/README.md \
		examples/ui-settings/sweat.json examples/ui-settings/src/*.swt examples/ui-settings/README.md \
		examples/ui-studio/sweat.json examples/ui-studio/src/*.swt examples/ui-studio/README.md \
		examples/sim-pool/sweat.json examples/sim-pool/src/main.swt examples/sim-counter/sweat.json examples/sim-counter/src/main.swt \
	    examples/sim-sqlite-tx/sweat.json examples/sim-sqlite-tx/src/main.swt examples/sim-quic-conn/sweat.json examples/sim-quic-conn/src/main.swt \
	    packages/sweat-motion/shaders/*.comp packages/sweat-motion/shaders/*.glsl packages/sweat-motion/assets/tase_wordmark_sdf.png \
	    packages/sweat-motion/README.md packages/sweat-motion/COMPOSING.md packages/sweat-motion/ROADMAP.md \
	    apps/smotion/sweat.json apps/smotion/src/*.swt apps/smotion/README.md \
	    examples/sweat-motion/orbit.json examples/sweat-motion/orbit.svg examples/sweat-motion/ember.json \
	    examples/sweat-motion/weave.json examples/sweat-motion/weave.obj examples/sweat-motion/scene.json; do \
	    test -f "$$file" && test ! -L "$$file" || exit 1; \
	    install -Dm 0644 "$$file" "$$root/$$file"; \
	done; \
	for pkg in $(PREVIEW_PACKAGES); do \
	    for file in packages/$$pkg/sweat.json packages/$$pkg/src/*.swt; do \
	        test -f "$$file" && test ! -L "$$file" || exit 1; \
	        install -Dm 0644 "$$file" "$$root/$$file"; \
	    done; \
	done; \
	install -m 0644 LICENSE LICENSE-UNICODE.txt TRADEMARK.md SECURITY.md CHANGELOG.md "$$root"; \
	install -m 0644 docs/PREVIEW.md "$$root/README.md"; \
	install -m 0644 docs/agent/llms.txt docs/agent/llms-full.txt docs/agent/dictionary.json "$$root/docs"; \
	(cd "$$tmp" && tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
	    --mode='u+rwX,go+rX,go-w' -cf "$(PREVIEW).tar" "$(PREVIEW)" && gzip -n "$(PREVIEW).tar" && \
	    sha256sum "$(PREVIEW).tar.gz" > "$(PREVIEW).tar.gz.sha256"); \
	mv -fT "$$tmp/$(PREVIEW).tar.gz" "build/$(PREVIEW).tar.gz"; \
	mv -fT "$$tmp/$(PREVIEW).tar.gz.sha256" "build/$(PREVIEW).tar.gz.sha256"; \
	cat "build/$(PREVIEW).tar.gz.sha256"

check-preview: preview
	python3 tests/test_preview.py build/$(PREVIEW).tar.gz

# All SDK targets share one inventory. Only code generation, linking and
# the executable suffix vary by host. Check the actual archives before signing.
SDK_TARGET ?= linux-x86_64
SDK_BIN = build/sdk-$(SDK_TARGET)/bin
SDK_SUFFIX =
SDK_FLAGS =
SDK_APPS = sgrep sprof sapi $(CLI_APPS) spack smotion sgpu sreq
SDK_TOOLS = $(notdir $(DEV_TOOLS))
AARCH64_CC ?= aarch64-linux-gnu-gcc
ifeq ($(SDK_TARGET),linux-aarch64)
SDK_FLAGS = --target aarch64
else ifneq ($(filter $(SDK_TARGET),macos-aarch64 windows-x64),)
SDK_FLAGS = --desktop-runtime --target $(SDK_TARGET)
ifeq ($(SDK_TARGET),windows-x64)
SDK_SUFFIX = .exe
endif
else ifneq ($(SDK_TARGET),linux-x86_64)
$(error unsupported SDK_TARGET)
endif
SDK_COMMANDS = sweat $(SDK_APPS) $(SDK_TOOLS)

.PHONY: sdk-tools sdk-commands check-sdk-parity check-sdk-inventory
sdk-tools:
	@echo $(SDK_TOOLS)

sdk-commands:
	@echo $(SDK_COMMANDS)

check-sdk-inventory:
	python3 tests/sdk_parity.py --inventory

check-sdk-parity:
	python3 tests/sdk_parity.py --archives "$(RELEASE_DIR)" --base "$(RELEASE_BASE)" $(if $(filter 1,$(WITH_SDK)),--previews)

ifeq ($(WITH_SDK),1)
release-manifest sign-release: check-sdk-parity
endif

.PHONY: sdk-binaries
sdk-binaries: bootstrap
	@set -eu; mkdir -p $(SDK_BIN); \
	compile() { ./$(STAGE2) build "$$1" $(SDK_FLAGS) --release --strip --no-cache --human -o "$(SDK_BIN)/$$2$(SDK_SUFFIX)"; }; \
	compile compiler sweat; \
	for app in $(filter-out smotion sgpu,$(SDK_APPS)); do compile "apps/$$app" "$$app"; done; \
	for tool in $(SDK_TOOLS); do \
	  case "$$tool" in \
	    gen-agent-dict) src=tools/agent-dict;; \
	    sweat-audit) src=tools/sweat_audit;; \
	    gen-unicode) src=tools/gen_unicode_tables.swt;; \
	    gen-tables) src=apps/sgrep/tools/gen_tables.swt;; \
	    spirv-to-sweat) src=tools/spirv_to_sweat.swt;; \
	    sweat-install|swt_to_stdlib) src="tools/$$tool.swt";; \
	    *) src="tools/$$tool";; \
	  esac; \
	  compile "$$src" "$$tool"; \
	done; \
	if test "$(SDK_TARGET)" = linux-aarch64; then \
	  ./$(STAGE2) build apps/smotion $(SDK_FLAGS) --emit-obj --release --link-c --no-cache --human -o $(SDK_BIN)/../smotion.o; \
	  $(AARCH64_CC) -pie -s -Wl,-z,relro,-z,now,-z,noexecstack -o $(SDK_BIN)/smotion $(SDK_BIN)/../smotion.o -ldl; \
	  ./$(STAGE2) build apps/sgpu $(SDK_FLAGS) --emit-obj --release --features vulkan --link-c --no-cache --human -o $(SDK_BIN)/../sgpu.o; \
	  $(AARCH64_CC) -pie -s -Wl,-z,relro,-z,now,-z,noexecstack -o $(SDK_BIN)/sgpu $(SDK_BIN)/../sgpu.o -ldl; \
	elif test "$(SDK_TARGET)" = linux-x86_64; then \
	  ./$(STAGE2) build apps/smotion --release --strip --link-c --no-cache --human -o $(SDK_BIN)/smotion; \
	  ./$(STAGE2) build apps/sgpu --release --strip --features vulkan --link-c --no-cache --human -o $(SDK_BIN)/sgpu; \
	else \
	  compile apps/smotion smotion; \
	  compile apps/sgpu sgpu; \
	fi
	python3 tests/sdk_parity.py --built "$(SDK_TARGET)" --built-dir "$(SDK_BIN)"

.PHONY: check-release release-source release-manifest check-memory check-security check-soak sign-release verify-release
check-memory: build/sweat
	python3 tests/test_memcheck.py --compiler build/sweat

# Manual only. Requires Valgrind on PATH. Opt in to strace with --inject.
check-security: check-memory
	python3 tests/test_security_tools.py --compiler build/sweat

SOAK_SECONDS ?= 60
check-soak: build/sweat
	python3 tests/test_security_soak.py --compiler build/sweat --seconds "$(SOAK_SECONDS)"

check-release: check-sdk-inventory
	$(MAKE) check-preview PREVIEW_ARCH=x86_64
	$(MAKE) check-preview PREVIEW_ARCH=aarch64
	python3 tests/test_release.py
	$(MAKE) release-manifest RELEASE_DIR=build WITH_SOURCE= WITH_SDK=

# Run from the reviewed snapshot commit. Archiving a tree omits Git metadata.
# Refuse a dirty tree so the archive cannot silently diverge from the
# reviewed sources the binaries were built from; ALLOW_DIRTY=1 overrides.
release-source:
	@set -eu; if test "$(ALLOW_DIRTY)" != "1" && test -n "$$(git status --porcelain)"; then \
	  echo "release-source: refusing to archive a dirty tree (git status --porcelain is non-empty)." >&2; \
	  echo "Commit or stash the changes, or re-run with ALLOW_DIRTY=1 to override." >&2; \
	  git status --short; exit 2; fi; \
	mkdir -p build; tmp=$$(mktemp build/.source.XXXXXXXX); \
	trap 'rm -f "$$tmp" "$$tmp.gz"' EXIT; \
	git -c tar.umask=0022 archive --format=tar --mtime=2000-01-01T00:00:00Z --prefix=$(RELEASE_BASE)/ 'HEAD^{tree}' > "$$tmp"; \
	gzip -n -9 -c "$$tmp" > "$$tmp.gz"; chmod 0644 "$$tmp.gz"; \
	mv -fT "$$tmp.gz" build/$(RELEASE_BASE)-source.tar.gz

# Package only the reviewed source archive and the freshly built binary set.
# Depends on release-source so the tarball is always freshly archived from
# HEAD (and the dirty-tree guard above applies) instead of trusting a
# possibly stale build/$(RELEASE_BASE)-source.tar.gz.
# Archive names follow docs/RELEASE.md / tests/sdk_parity.py: Linux SDKs
# carry a -sdk suffix, macOS is a plain tar.gz, Windows is a .zip. The
# macOS/Windows archives still need native signing/testing before release.
.PHONY: sdk-package linux-sdk
sdk-package: release-source sdk-binaries
	@set -eu; \
	case "$(SDK_TARGET)" in \
	  linux-*) name=$(RELEASE_BASE)-$(SDK_TARGET)-sdk; format=tar ;; \
	  macos-*) name=$(RELEASE_BASE)-$(SDK_TARGET); format=tar ;; \
	  windows-*) name=$(RELEASE_BASE)-$(SDK_TARGET); format=zip ;; \
	  *) echo "sdk-package: unsupported SDK_TARGET $(SDK_TARGET)" >&2; exit 2 ;; \
	esac; \
	tmp=$$(mktemp -d build/.sdk.XXXXXXXX); \
	trap 'rm -rf "$$tmp"' EXIT; \
	tar -xzf build/$(RELEASE_BASE)-source.tar.gz -C "$$tmp"; \
	mv "$$tmp/$(RELEASE_BASE)" "$$tmp/$$name"; mkdir "$$tmp/$$name/bin"; \
	for exe in $(SDK_COMMANDS); do \
	  install -m 0755 "$(SDK_BIN)/$$exe$(SDK_SUFFIX)" "$$tmp/$$name/bin/$$exe$(SDK_SUFFIX)"; \
	done; \
	if test "$$format" = zip; then \
	  printf '%s\n' \
	    'import os, sys, zipfile' \
	    'root, out = sys.argv[1], sys.argv[2]' \
	    'base = os.path.dirname(root)' \
	    'entries = []' \
	    'for dirpath, _dirs, files in os.walk(root):' \
	    '    for f in files:' \
	    '        full = os.path.join(dirpath, f)' \
	    '        entries.append((os.path.relpath(full, base), full))' \
	    'with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:' \
	    '    for arc, full in sorted(entries):' \
	    '        info = zipfile.ZipInfo(arc, date_time=(1980, 1, 1, 0, 0, 0))' \
	    '        info.create_system = 3' \
	    '        info.external_attr = (0o100755 if os.access(full, os.X_OK) else 0o100644) << 16' \
	    '        info.compress_type = zipfile.ZIP_DEFLATED' \
	    '        zf.writestr(info, open(full, "rb").read(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)' \
	    > "$$tmp/mkzip.py"; \
	  python3 "$$tmp/mkzip.py" "$$tmp/$$name" "build/$$name.zip"; \
	else \
	  tar -C "$$tmp" --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
	    --mode='u+rwX,go+rX,go-w' -cf "$$tmp/sdk.tar" "$$name"; \
	  gzip -n -9 "$$tmp/sdk.tar"; mv -fT "$$tmp/sdk.tar.gz" "build/$$name.tar.gz"; \
	fi

linux-sdk:
	@case "$(SDK_TARGET)" in linux-*) ;; *) echo "linux-sdk requires a Linux SDK_TARGET" >&2; exit 2;; esac
	$(MAKE) --no-print-directory sdk-package SDK_TARGET=$(SDK_TARGET)

release-manifest:
	@set -eu; cd "$$RELEASE_DIR"; tmp=$$(mktemp .sums.XXXXXXXX); trap 'rm -f "$$tmp"' EXIT; \
	sha256sum $(RELEASE_FILES) > "$$tmp"; \
	chmod 0644 "$$tmp"; mv -fT "$$tmp" $(RELEASE_SUMS)

# Only sign a reviewed manifest. Never generate, import or choose a maintainer key.
RELEASE_DIR ?= build
export SIGNING_KEY ALLOWED_SIGNERS RELEASE_DIR
sign-release:
ifneq ($(WITH_SOURCE):$(WITH_SDK),1:1)
	@test "$(REHEARSAL)" = 1 || { echo "sign-release requires WITH_SOURCE=1 WITH_SDK=1 (use REHEARSAL=1 only with disposable test keys)" >&2; exit 2; }
endif
	@set -eu; : "$${SIGNING_KEY:?Set SIGNING_KEY to the absolute path of your release key}"; \
	cd "$$RELEASE_DIR"; sums=$(RELEASE_SUMS); \
	sha256sum $(RELEASE_FILES) | cmp - "$$sums"; \
	tmp=$$(mktemp .sig.XXXXXXXX); trap 'rm -f "$$tmp"' EXIT; \
	ssh-keygen -Y sign -f "$$SIGNING_KEY" -n sweat-release < "$$sums" > "$$tmp"; \
	chmod 0644 "$$tmp"; mv -fT "$$tmp" "$$sums.sig"

verify-release:
ifneq ($(WITH_SOURCE):$(WITH_SDK),1:1)
	@test "$(REHEARSAL)" = 1 || { echo "verify-release requires WITH_SOURCE=1 WITH_SDK=1 (use REHEARSAL=1 only with disposable test keys)" >&2; exit 2; }
endif
	@set -eu; : "$${ALLOWED_SIGNERS:?Set ALLOWED_SIGNERS to the absolute path of the trusted signers file}"; \
	cd "$$RELEASE_DIR"; sums=$(RELEASE_SUMS); \
	ssh-keygen -Y verify -f "$$ALLOWED_SIGNERS" -I taserob -n sweat-release -s "$$sums.sig" < "$$sums"; \
	sha256sum $(RELEASE_FILES) | cmp - "$$sums"
ifeq ($(WITH_SDK),1)
	$(MAKE) check-sdk-parity
endif

bench: bootstrap browser
	python3 tests/bench_browser.py

bench-rust: bootstrap
	python3 tests/bench_vs_rust.py --compiler ./$(STAGE2) --runs 5

clean:
	rm -f ./sweat
	rm -rf build .sweat

# Local model tests. Only the optional differential suite requires Tear.
.PHONY: check-simulation check-simulation-tear
TEAR ?= tear
check-simulation: build/sweat
	build/sweat test packages/simulation --human
	python3 tests/test_simulation.py
	python3 tests/test_virtual_time.py --compiler ./$(STAGE2)
	python3 tests/test_progress_history.py --compiler ./$(STAGE2)

check-simulation-tear: check-simulation
	python3 tests/test_simulation.py --tear "$(TEAR)"
