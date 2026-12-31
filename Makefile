DEPS_DIR       ?= $(HOME)/qcast-deps
OPENSSL_PREFIX ?= $(DEPS_DIR)/openssl
NGTCP2_PREFIX  ?= $(DEPS_DIR)/ngtcp2
BLST_PREFIX    ?= $(DEPS_DIR)/blst
TLC_JAR        ?= $(DEPS_DIR)/tla2tools.jar
SHADOW_BIN     ?= $(DEPS_DIR)/shadow/bin/shadow
SEEDS          ?= 1 2 3 4 5 6 7 8 9 10

CFLAGS  := -O3 -Wall -Wextra -I$(OPENSSL_PREFIX)/include -I$(NGTCP2_PREFIX)/include -I$(BLST_PREFIX)/bindings
LDFLAGS := -L$(OPENSSL_PREFIX)/lib64 -Wl,-rpath,$(OPENSSL_PREFIX)/lib64 \
           -L$(NGTCP2_PREFIX)/lib -Wl,-rpath,$(NGTCP2_PREFIX)/lib \
           -L$(BLST_PREFIX)

.PHONY: all build formal bench-crypto bench-merkle netem shadow sim seacast-upstream analyze clean

all: build formal bench-crypto bench-merkle netem shadow sim analyze

build: bin/qcastd bin/bench_crypto bin/ossl_quic_bench bin/ngtcp2_newtoken_bench

bin/qcastd: cmd/qcastd/main.go internal/crypto/rs_merkle.go internal/netwrap/shadow_conn.go internal/relay/qcast.go internal/relay/seacast.go
	mkdir -p bin results
	CGO_ENABLED=1 go build -o bin/qcastd ./cmd/qcastd

bin/bench_crypto: c/bench_crypto.c
	mkdir -p bin results
	gcc $(CFLAGS) c/bench_crypto.c -o bin/bench_crypto$(LDFLAGS) -lcrypto -lblst -lm

bin/ossl_quic_bench: c/ossl_quic_bench.c
	mkdir -p bin results
	gcc $(CFLAGS) c/ossl_quic_bench.c -o bin/ossl_quic_bench$(LDFLAGS) -lssl -lcrypto -lpthread

bin/ngtcp2_newtoken_bench: c/ngtcp2_newtoken_bench.c
	mkdir -p bin results
	gcc $(CFLAGS) c/ngtcp2_newtoken_bench.c -o bin/ngtcp2_newtoken_bench$(LDFLAGS) -lngtcp2 -lngtcp2_crypto_ossl -lssl -lcrypto

formal:
	mkdir -p results
	java -XX:+UseParallelGC -cp $(TLC_JAR) tlc2.TLC -workers auto -config formal/QCast.cfg formal/QCast.tla

bench-crypto: bin/bench_crypto
	mkdir -p results
	taskset -c 0 ./bin/bench_crypto 1000 > results/table5_crypto.csv

bench-merkle: bin/qcastd
	mkdir -p results
	taskset -c 0 ./bin/qcastd -bench-merkle=1000 > results/go_merkle.csv

netem: bin/ossl_quic_bench bin/ngtcp2_newtoken_bench
	OPENSSL_BIN=$(OPENSSL_PREFIX)/bin/openssl bash scripts/run_netem_quic.sh results/netem 1000

seacast-upstream:
	mkdir -p third_party results
	test -d third_party/seacast-go || git clone https://github.com/cskiraly/seacast-go third_party/seacast-go
	cd third_party/seacast-go && git rev-parse HEAD > ../../results/seacast_commit.txt && go test ./...

sim:
	mkdir -p results
	python3 sim/wan_sim.py --out results/wan_sim_1000.csv --adv-out results/adv_stress_1000.csv --nodes 1000 --seeds 10

analyze:
	python3 analysis/stats_to_latex.py --shadow-root results/shadow --netem-root results/netem --sim-csv results/wan_sim_1000.csv --adv-csv results/adv_stress_1000.csv --out-dir results/paper_out

clean:
	rm -rf bin results
