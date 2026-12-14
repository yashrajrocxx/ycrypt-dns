.PHONY: all run build-data-plane install-python clean

all: run

build-data-plane:
	@echo "[*] Building Rust Data Plane (release mode)..."
	cd data-plane && cargo build --release

install-python:
	@echo "[*] Installing Python dependencies..."
	cd control-plane && pip install -r requirements.txt

run: build-data-plane
	@echo "=========================================="
	@echo "               STARTING APPS              "
	@echo "=========================================="
	python3 run.py

clean:
	cd data-plane && cargo clean
	rm -f storage/ycrypt_sync.fifo
	rm -rf control-plane/__pycache__
