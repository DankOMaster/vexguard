FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY packages ./packages
COPY apps ./apps

RUN npm ci --ignore-scripts
RUN npm run build

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production

COPY --from=builder /app/package.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages ./packages

RUN mkdir -p /data
EXPOSE 8787

CMD ["node", "packages/cli/dist/bin.js", "proxy", "--host", "0.0.0.0", "--port", "8787", "--sqlite", "/data/audit.sqlite"]
