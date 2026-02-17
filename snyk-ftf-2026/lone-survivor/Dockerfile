FROM ubuntu:24.04

RUN apt-get update && \
    apt-get install -y --no-install-recommends socat && \
    rm -rf /var/lib/apt/lists/*

RUN useradd -m ctf
WORKDIR /home/ctf

COPY challenge/chall /home/ctf/chall
COPY challenge/flag.txt /home/ctf/flag.txt
RUN chmod +x /home/ctf/chall && \
    chown -R ctf:ctf /home/ctf

USER ctf
EXPOSE 10001
CMD ["socat", "TCP-LISTEN:10001,reuseaddr,fork", "EXEC:/home/ctf/chall,pty,stderr"]
