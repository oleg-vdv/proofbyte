FROM node:24-bookworm-slim
WORKDIR /app
COPY --chown=node:node server.mjs store.mjs credentials.mjs threats.json ./
COPY --chown=node:node public ./public
USER node
ENV PROOFBYTE_BIND=0.0.0.0 PROOFBYTE_DATABASE=/data/proofbyte.sqlite PROOFBYTE_USERS_FILE=/run/proofbyte/credentials.json
EXPOSE 3000
CMD ["node", "server.mjs"]
