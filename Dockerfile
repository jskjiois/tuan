# Воробьев
FROM nginx:stable-alpine AS client
COPY index.html logo.png /usr/share/nginx/html/
COPY nginx.conf /etc/nginx/conf.d/default.conf

FROM node:22-alpine AS server
WORKDIR /app
COPY server.js rag.js knowledge.json ./
RUN mkdir /data && chown node:node /data
USER node
ENV DATA_DIR=/data
CMD ["node", "server.js"]
