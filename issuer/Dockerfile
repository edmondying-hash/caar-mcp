# Build context is the repository root (see railway.toml). Do not set
# Railway's root directory to issuer/: this image needs typescript/ as well.
# Node 24 supplies ML-DSA in node:crypto (OpenSSL 3.5, Node >= 24.7). The
# package engines stay >=22.13 so a classical issuer can still run on Node 22.
# This image is shared with production, which moves to Node 24 on its next build.
FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY typescript/package.json typescript/package-lock.json typescript/
COPY typescript/tsconfig.json typescript/tsconfig.build.json typescript/
COPY typescript/src typescript/src
RUN cd typescript && npm ci && npm run build
COPY issuer/package.json issuer/package-lock.json issuer/.npmrc issuer/
COPY issuer/tsconfig.json issuer/tsconfig.build.json issuer/
COPY issuer/src issuer/src
RUN cd issuer && npm ci && npm run build && npm prune --omit=dev
# Optional AWS KMS signer support. The default image has no AWS SDK. Set the
# build argument (Railway passes a service variable of the same name) to an
# exact @aws-sdk/client-kms version, for example 3.1187.0, to add it.
ARG CAAR_ISSUER_AWS_KMS_SDK=""
RUN if [ -n "$CAAR_ISSUER_AWS_KMS_SDK" ]; then \
      cd issuer && npm install --omit=dev --no-save --ignore-scripts "@aws-sdk/client-kms@${CAAR_ISSUER_AWS_KMS_SDK}"; \
    fi

FROM node:24-bookworm-slim
WORKDIR /app/issuer
ENV NODE_ENV=production
COPY --from=build --chown=node:node /app/issuer/package.json ./package.json
COPY --from=build --chown=node:node /app/issuer/node_modules ./node_modules
COPY --from=build --chown=node:node /app/issuer/dist ./dist
COPY --chown=node:node issuer/migrations ./migrations
USER node
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/health').then((r)=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "dist/index.js"]
