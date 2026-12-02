# National Cyber Reporting Connector -- development and packaging.
#
# The two that matter:
#   make test     run the suite
#   make deb      build an installable Debian package
#
.DEFAULT_GOAL := help

PKG        := national-cyber-connector
VERSION    := $(shell sed -n 's/^version *= *"\(.*\)"/\1/p' pyproject.toml)
ARCH       := $(shell dpkg --print-architecture 2>/dev/null || echo amd64)
PY         := python3
# The venv is built by, and therefore tied to, this interpreter's minor version.
PY_MM      := $(shell $(PY) -c 'import sys; print("%d.%d" % sys.version_info[:2])')
# The next minor, for an upper bound on the python dependency: the bundled venv
# contains a compiled extension (rpds-py, via referencing) built for PY_MM.
PY_NEXT    := $(shell $(PY) -c 'import sys; print("%d.%d" % (sys.version_info[0], sys.version_info[1] + 1))')

VENV       := .venv
BUILD      := build/deb
ROOT       := $(BUILD)/$(PKG)_$(VERSION)_$(ARCH)
DIST       := dist
DEB        := $(DIST)/$(PKG)_$(VERSION)_$(ARCH).deb

OPT_DIR    := $(ROOT)/opt/$(PKG)
VENV_DIR   := $(OPT_DIR)/venv

.PHONY: help venv install-dev test run deb install uninstall purge clean status logs

help:
	@echo "$(PKG) $(VERSION)  (arch $(ARCH), python $(PY_MM))"
	@echo ""
	@echo "  make install-dev   local virtualenv in $(VENV) with test extras"
	@echo "  make test          run the test suite (no network)"
	@echo "  make run           run the connector locally on a scratch database"
	@echo ""
	@echo "  make deb           build $(DEB)"
	@echo "  make install       build, then install it with apt (asks for sudo)"
	@echo "  make uninstall     remove the package, keep the data"
	@echo "  make purge         remove the package AND delete all data"
	@echo "  make status        systemctl status + recent logs"
	@echo ""
	@echo "  make clean         remove build/ and dist/"

# ---------------------------------------------------------------- development
$(VENV)/bin/python:
	$(PY) -m venv $(VENV)
	$(VENV)/bin/pip install --quiet --upgrade pip

venv install-dev: $(VENV)/bin/python
	$(VENV)/bin/pip install --quiet -e ".[test]"
	@echo "ready: $(VENV)/bin/connector"

test: install-dev
	$(VENV)/bin/python -m pytest tests/ -q

# A scratch instance: its own databases under build/, its own token, so it
# cannot touch a real deployment's data.
run: install-dev
	@mkdir -p build/run
	@echo "admin UI on http://$${CONNECTOR_UI_HOST:-127.0.0.1}:$${CONNECTOR_UI_PORT:-8770}/  token: dev-token"
	CONNECTOR_UI_TOKEN=dev-token \
	CONNECTOR_CONFIG_DB_PATH=build/run/connector-config.db \
	CONNECTOR_OUTBOX_PATH=build/run/connector-outbox.db \
	$(VENV)/bin/python -m connector.cli serve

# ------------------------------------------------------------------ packaging
# Built with dpkg-deb against a staging tree rather than debhelper: dpkg-deb is
# present on every Debian-family host, so `make deb` needs no build-deps.
deb: clean-root
	@echo "==> virtualenv for $(PKG) $(VERSION) (python $(PY_MM), $(ARCH))"
	@mkdir -p $(OPT_DIR) $(DIST)
	$(PY) -m venv --copies $(VENV_DIR)
	$(VENV_DIR)/bin/pip install --quiet --upgrade pip
	$(VENV_DIR)/bin/pip install --quiet .
	@# Records what the postinst reports if the venv will not run on the host.
	@echo "$(PY_MM)" > $(OPT_DIR)/PYTHON_VERSION
	@# Byte-code caches are build-host paths and pure noise in a package.
	@find $(VENV_DIR) -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
	@# pip keeps a wheel cache and installer metadata that nothing needs at runtime.
	@rm -rf $(VENV_DIR)/share/python-wheels 2>/dev/null || true

	@echo "==> service, config and docs"
	@install -D -m 0644 deploy/$(PKG).service $(ROOT)/lib/systemd/system/$(PKG).service
	@install -D -m 0644 deploy/connector.env.example $(ROOT)/usr/share/$(PKG)/connector.env.example
	@install -D -m 0644 README.md   $(ROOT)/usr/share/doc/$(PKG)/README.md
	@install -D -m 0644 LICENSE     $(ROOT)/usr/share/doc/$(PKG)/copyright

	@echo "==> control metadata"
	@mkdir -p $(ROOT)/DEBIAN
	@sed -e 's|@VERSION@|$(VERSION)|' \
	     -e 's|@ARCH@|$(ARCH)|' \
	     -e 's|@PYDEP@|python3 (>= $(PY_MM)), python3 (<< $(PY_NEXT))|' \
	     -e 's|@SIZE@|$(shell du -sk $(ROOT) | cut -f1)|' \
	     packaging/deb/control.in > $(ROOT)/DEBIAN/control
	@install -m 0755 packaging/deb/postinst $(ROOT)/DEBIAN/postinst
	@install -m 0755 packaging/deb/prerm    $(ROOT)/DEBIAN/prerm
	@install -m 0755 packaging/deb/postrm   $(ROOT)/DEBIAN/postrm

	@echo "==> dpkg-deb"
	@dpkg-deb --root-owner-group --build $(ROOT) $(DEB) >/dev/null
	@echo ""
	@dpkg-deb --info $(DEB) | sed -n '1,4p'
	@echo "built: $(DEB)  ($$(du -h $(DEB) | cut -f1))"

install: deb
	sudo apt-get install -y ./$(DEB)

uninstall:
	sudo apt-get remove -y $(PKG)

purge:
	@echo "This DELETES the outbox and every stored credential."
	sudo apt-get purge -y $(PKG)

status:
	@systemctl status $(PKG) --no-pager || true
	@journalctl -u $(PKG) -n 20 --no-pager || true

logs:
	journalctl -u $(PKG) -fk

# ---------------------------------------------------------------------- clean
.PHONY: clean-root
clean-root:
	@rm -rf $(ROOT)

clean:
	rm -rf build dist
