FROM node:22-slim

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=10000

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY index.html ./
COPY css ./css
COPY js ./js
COPY server ./server

# Ensure writable data directory exists for non-root user and strip local artifacts/tests
RUN rm -rf /app/server/data /app/server/tests \
    && mkdir -p /app/server/data \
    && chown -R node:node /app

USER node

EXPOSE 10000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 10000) + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["npm", "start"]
