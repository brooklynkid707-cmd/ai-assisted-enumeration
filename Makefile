.PHONY: install samples run live test clean

PY ?= python3

install:
	$(PY) -m pip install --break-system-packages -r requirements.txt

samples:
	$(PY) scripts/generate_sample_data.py --out samples

run:
	$(PY) -m aienum run --scope samples/scope.yaml --nmap samples/nmap.xml --dns samples/dns.json \
	    --http samples/http.json --tls samples/tls.json --buckets samples/buckets.json --out reports/

# Lab-only live scan of loopback. samples/scope-lab.yaml allows 127.0.0.1 only.
live:
	$(PY) -m aienum live --scope samples/scope-lab.yaml --target 127.0.0.1 --ports 1-1024

test:
	$(PY) -m pytest -q

clean:
	rm -rf reports/*.json reports/*.md .pytest_cache
	find . -name __pycache__ -type d -exec rm -rf {} +
