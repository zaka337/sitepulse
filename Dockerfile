# The sitepulse MCP server, for registries and sandboxes that run a server from a Dockerfile.
# It talks to the client over standard input and output:
#
#   docker build -t sitepulse .
#   docker run -i --rm sitepulse
#
# Local and private network addresses are refused unless SITEPULSE_ALLOW_PRIVATE=1 is set in the environment.
# Leave it unset unless you run the server yourself and want to scan your own development server.

FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json tsup.config.ts ./
COPY src ./src
RUN npm run build

FROM node:22-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=build /app/dist ./dist
USER node
ENTRYPOINT ["node", "dist/mcp.js"]
