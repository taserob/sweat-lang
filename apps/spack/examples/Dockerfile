# Build the repository's hello example as build/hello first.
FROM scratch AS prepare
ARG MESSAGE=Hello
RUN mkdir -p /etc && echo "$MESSAGE" > /etc/greeting
COPY --chmod=0755 hello /hello

FROM scratch
COPY --from=prepare /hello /hello
COPY --from=prepare /etc/greeting /etc/greeting
LABEL org.opencontainers.image.title="Sweat hello"
USER 65532:65532
ENTRYPOINT ["/hello"]
