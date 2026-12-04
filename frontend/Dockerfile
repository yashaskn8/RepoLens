ARG NODE_BASE
ARG NODE_RUNTIME_BASE
ARG NODE_OS_BASE
FROM ${NODE_BASE} AS build
ARG NEXT_PUBLIC_API_BASE_URL
ENV NEXT_PUBLIC_API_BASE_URL=${NEXT_PUBLIC_API_BASE_URL} NEXT_TELEMETRY_DISABLED=1
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY next.config.mjs next-env.d.ts tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev --no-audit --no-fund
FROM ${NODE_RUNTIME_BASE} AS node-runtime
FROM ${NODE_OS_BASE}
ARG SOURCE_COMMIT
ARG NEXT_PUBLIC_API_BASE_URL
LABEL org.opencontainers.image.source="https://github.com/yashaskn8/RepoLens" \
      org.opencontainers.image.revision="${SOURCE_COMMIT}"
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 NEXT_PUBLIC_API_BASE_URL=${NEXT_PUBLIC_API_BASE_URL}
WORKDIR /app
ENV PATH="/nodejs/bin:${PATH}" LD_LIBRARY_PATH=/nodejs/lib
# The signed Node executable uses its bundled OpenSSL and needs these GCC libraries.
# Retain their package metadata so the image scanner can still account for them.
COPY --from=node-runtime /nodejs/bin/node /nodejs/bin/node
COPY --from=node-runtime /usr/lib/*-linux-gnu/libgcc_s.so.1 /nodejs/lib/
COPY --from=node-runtime /usr/lib/*-linux-gnu/libstdc++.so.6.* /nodejs/lib/libstdc++.so.6
COPY --from=node-runtime /var/lib/dpkg/status.d/libgcc-s1* /var/lib/dpkg/status.d/libstdc++6* /var/lib/dpkg/status.d/gcc-14-base* /var/lib/dpkg/status.d/
COPY --from=node-runtime /usr/share/doc/gcc-14-base /usr/share/doc/gcc-14-base
COPY --from=build --chown=10001:10001 /app/package.json ./
COPY --from=build --chown=10001:10001 /app/node_modules ./node_modules
COPY --from=build --chown=10001:10001 /app/.next ./.next
COPY --from=build --chown=10001:10001 /app/next.config.mjs ./
USER 10001:10001
EXPOSE 3000
ENTRYPOINT ["/nodejs/bin/node"]
CMD ["node_modules/next/dist/bin/next", "start", "-H", "0.0.0.0"]
