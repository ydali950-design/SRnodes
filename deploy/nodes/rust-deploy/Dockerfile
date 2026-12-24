FROM scratch

COPY jz-node /usr/local/bin/jz-node
COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
LABEL io.jznode.runtime="rust-v1"
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=5s --timeout=3s --start-period=35s --retries=3 CMD ["/usr/local/bin/jz-node", "health", "--config", "/etc/jznode-rust/config.json"]
ENTRYPOINT ["/usr/local/bin/jz-node"]
CMD ["run", "--config", "/etc/jznode-rust/config.json"]
