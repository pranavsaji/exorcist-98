FROM node:20.12.2-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000
WORKDIR /app
COPY package.json pnpm-lock.yaml ./
RUN corepack enable && pnpm install --frozen-lockfile
COPY . .
RUN pnpm build
USER node
CMD ["node", "dist/index.js"]
