FROM node:22-alpine

WORKDIR /app

COPY shared-auth /shared-auth
RUN cd /shared-auth && npm ci --omit=dev

COPY prime-service/package*.json ./

RUN npm ci --omit=dev

COPY prime-service .

EXPOSE 3002

CMD ["npm", "start"]
