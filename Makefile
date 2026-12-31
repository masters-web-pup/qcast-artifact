OPENSSL_PREFIX ?= /opt/openssl-3.5.7
NGTCP2_PREFIX  ?= /opt/ngtcp2
BLST_PREFIX    ?= /opt/blst
TLC_JAR        ?= /opt/tla2tools.jar
SHADOW_BIN     ?= shadow
SEEDS          ?= 1 2 3 4 5 6 7 8 9 10

CFLAGS  := -O3 -Wall -Wextra -I$(OPENSSL_PREFIX)/include -I$(NGTCP2_PREFIX)/include -I$(BLST_PREFIX)/bindings
LDFLAGS := -L$(OPENSSL_PREFIX)/lib64 -Wl,-rpath,$(OPENSSL_PREFIX)/lib64 \
           -L$(NGTCP2_PREFIX)/lib -Wl,-rpath,$(NGTCP2_PREFIX)/lib \
           -L$(BLST_PREFIX)

.PHONY: all build formal bench-crypto bench-merkle netem shadow sim seacast-upstream analyze clean

all: build formal bench-crypto bench-merkle netem shadow sim analyze

build:
	mkdir -p bin results
	go build -o bin/qcastd ./cmd/qcastd
	gcc $(CFLAGS) c/bench_crypto.c -o bin/bench_crypto $(LDFLAGS) -lcrypto -lblst -lm
	gcc $(CFLAGS) c/ossl_quic_bench.c -o bin/ossl_quic_bench $(LDFLAGS) -lssl -lcrypto -lpthread
	gcc $(CFLAGS) c/ngtcp2_newtoken_bench.c -o bin/ngtcp2_newtoken_bench $(LDFLAGS) -lngtcp2 -lngtcp2_crypto_ossl -lssl -lcrypto

formal:
	java -XX:+UseParallelGC -cp $(TLC_JAR) tlc2.TLC -workers auto -config formal/QCast.cfg formal/QCast.tla

bench-crypto: build
	taskset -c 0 ./bin/bench_crypto 1000 > results/table5_crypto.csv

bench-merkle: build
	taskset -c 0 ./bin/qcastd -bench-merkle=1000 > results/go_merkle.csv

netem: build
	OPENSSL_BIN=$(OPENSSL_PREFIX)/bin/openssl bash scripts/run_netem_quic.sh results/netem 1000

shadow: build
	for S in $(SEEDS); do \
		python3 sim/gen_shadow_config.py --out-dir results/shadow/qcast_50_25_1p/seed_$$S --bin bin/qcastd --nodes 100 --seed $$S --mode qcast --home-down 50 --home-up 25 --proofs 1 --gate; \
		$(SHADOW_BIN) results/shadow/qcast_50_25_1p/seed_$$S/shadow.yaml > results/shadow/qcast_50_25_1p/seed_$$S/shadow.log; \
		python3 sim/gen_shadow_config.py --out-dir results/shadow/seacast_50_25_1p/seed_$$S --bin bin/qcastd --nodes 100 --seed $$S --mode seacast --home-down 50 --home-up 25 --proofs 1 --gate; \
		$(SHADOW_BIN) results/shadow/seacast_50_25_1p/seed_$$S/shadow.yaml > results/shadow/seacast_50_25_1p/seed_$$S/shadow.log; \
		python3 sim/gen_shadow_config.py --out-dir results/shadow/gossipsub_50_25_1p/seed_$$S --bin bin/qcastd --nodes 100 --seed $$S --mode gossipsub --home-down 50 --home-up 25 --proofs 1 --homogeneous-d8; \
		$(SHADOW_BIN) results/shadow/gossipsub_50_25_1p/seed_$$S/shadow.yaml > results/shadow/gossipsub_50_25_1p/seed_$$S/shadow.log; \
		python3 sim/gen_shadow_config.py --out-dir results/shadow/qcast_30_15_8p/seed_$$S --bin bin/qcastd --nodes 100 --seed $$S --mode qcast --home-down 30 --home-up 15 --proofs 8 --gate; \
		$(SHADOW_BIN) results/shadow/qcast_30_15_8p/seed_$$S/shadow.yaml > results/shadow/qcast_30_15_8p/seed_$$S/shadow.log; \
		python3 sim/gen_shadow_config.py --out-dir results/shadow/seacast_30_15_8p/seed_$$S --bin bin/qcastd --nodes 100 --seed $$S --mode seacast --home-down 30 --home-up 15 --proofs 8 --gate; \
		$(SHADOW_BIN) results/shadow/seacast_30_15_8p/seed_$$S/shadow.yaml > results/shadow/seacast_30_15_8p/seed_$$S/shadow.log; \
		python3 sim/gen_shadow_config.py --out-dir results/shadow/qcast_50_25_1p_byz33/seed_$$S --bin bin/qcastd --nodes 100 --seed $$S --mode qcast --home-down 50 --home-up 25 --proofs 1 --byz-frac 0.33 --gate; \
		$(SHADOW_BIN) results/shadow/qcast_50_25_1p_byz33/seed_$$S/shadow.yaml > results/shadow/qcast_50_25_1p_byz33/seed_$$S/shadow.log; \
	done
	for S in 1 2 3 4 5; do \
		python3 sim/gen_shadow_config.py --out-dir results/shadow/sybil_nogate/seed_$$S --bin bin/qcastd --nodes 100 --seed $$S --mode qcast --proofs 4 --slots 3 --sybils 10 --sybil-prefixes 5 --shared-cpu; \
		$(SHADOW_BIN) results/shadow/sybil_nogate/seed_$$S/shadow.yaml > results/shadow/sybil_nogate/seed_$$S/shadow.log; \
		python3 sim/gen_shadow_config.py --out-dir results/shadow/sybil_gate/seed_$$S --bin bin/qcastd --nodes 100 --seed $$S --mode qcast --proofs 4 --slots 3 --sybils 10 --sybil-prefixes 5 --gate --shared-cpu; \
		$(SHADOW_BIN) results/shadow/sybil_gate/seed_$$S/shadow.yaml > results/shadow/sybil_gate/seed_$$S/shadow.log; \
	done

seacast-upstream:
	mkdir -p third_party
	test -d third_party/seacast-go || git clone https://github.com/cskiraly/seacast-go third_party/seacast-go
	cd third_party/seacast-go && git rev-parse HEAD > ../../results/seacast_commit.txt && go test ./...

sim:
	python3 sim/wan_sim.py --out results/wan_sim_1000.csv --nodes 1000 --seeds 10

analyze:
	python3 analysis/stats_to_latex.py --shadow-root results/shadow --netem-root results/netem --sim-csv results/wan_sim_1000.csv --out-dir results/paper_out

clean:
	rm -rf bin results
