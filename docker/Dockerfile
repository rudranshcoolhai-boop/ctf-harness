FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash ca-certificates curl git tmux gdb file binutils elfutils \
    patchelf strace ltrace tshark radare2 gcc g++ make jq ripgrep \
    python3 python3-pip python3-venv \
    && rm -rf /var/lib/apt/lists/*

# Install uv globally
RUN curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh

# Create non-root ctf user
RUN useradd -m -s /bin/bash -u 1000 ctf || true
USER ctf
WORKDIR /opt/ctf-harness

# Install Freehand CLI + CTF Python libraries
RUN uv tool install freehand-ai
ENV PATH="/home/ctf/.local/bin:${PATH}"

COPY --chown=ctf:ctf pyproject.toml /opt/ctf-harness/
COPY --chown=ctf:ctf tools /opt/ctf-harness/tools
COPY --chown=ctf:ctf freehand /opt/ctf-harness/freehand

RUN uv sync --no-dev \
    && uv pip install --python .venv/bin/python pwntools ropper z3-solver pycryptodome

RUN mkdir -p /home/ctf/.freehand/skills \
    && cp /opt/ctf-harness/freehand/AGENTS.md /home/ctf/.freehand/AGENTS.md \
    && cp -r /opt/ctf-harness/freehand/skills/* /home/ctf/.freehand/skills/ \
    && cp /opt/ctf-harness/freehand/config.example.json /home/ctf/.freehand/config.json

ENV PYTHONPATH="/opt/ctf-harness"
ENV PATH="/opt/ctf-harness/.venv/bin:/home/ctf/.local/bin:${PATH}"
WORKDIR /work
CMD ["bash"]
