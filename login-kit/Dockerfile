FROM node:24-bookworm-slim

ENV NODE_ENV=production
WORKDIR /app

COPY --chown=node:node package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

COPY --chown=node:node server.js auth.js auth-store.js gateway-utils.js upstream-relay.js ./

USER node
EXPOSE 3000
CMD ["node", "server.js"]
