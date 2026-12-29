FROM scratch
LABEL org.opencontainers.image.title="CampusEats test-only Toxiproxy" \
      org.opencontainers.image.source="https://github.com/Shopify/toxiproxy" \
      org.opencontainers.image.revision="ff428b0e2c46af894c55711c2a3e427fce6b1ef2" \
      org.opencontainers.image.version="2.13.0-campuseats.go1.27.5" \
      org.opencontainers.image.licenses="MIT"
COPY toxiproxy /toxiproxy
COPY toxiproxy-cli /toxiproxy-cli
COPY LICENSE /licenses/toxiproxy-LICENSE
ENV LOG_LEVEL=info
EXPOSE 8474/tcp
ENTRYPOINT ["/toxiproxy"]
CMD ["-host=0.0.0.0"]
