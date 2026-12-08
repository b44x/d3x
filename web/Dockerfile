# d3x web dashboard (Next.js standalone output).
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM node:22-alpine AS build
WORKDIR /app
ARG NEXT_PUBLIC_D3X_API_URL=http://localhost:8000
ENV NEXT_PUBLIC_D3X_API_URL=$NEXT_PUBLIC_D3X_API_URL \
    NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
RUN addgroup -S d3x && adduser -S d3x -G d3x
COPY --from=build --chown=d3x:d3x /app/.next/standalone ./
COPY --from=build --chown=d3x:d3x /app/.next/static ./.next/static
USER d3x
EXPOSE 3000
CMD ["node", "server.js"]
