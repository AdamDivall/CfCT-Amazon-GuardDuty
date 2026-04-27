.PHONY: build clean lint test

PACKAGE_DIR := package
ZIP_FILE := guardduty.zip

build: clean
	pip install -r requirements.txt -t $(PACKAGE_DIR)/ --quiet
	cp lambda/index.py $(PACKAGE_DIR)/
	cd $(PACKAGE_DIR) && zip -qr ../$(ZIP_FILE) .

clean:
	rm -rf $(PACKAGE_DIR) $(ZIP_FILE)

lint:
	cfn-lint enable-guardduty.yaml
	python -m py_compile lambda/index.py

test:
	pytest tests/ -v --cov=lambda --cov-report=term-missing
