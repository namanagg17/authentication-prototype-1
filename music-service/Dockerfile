FROM node:22-alpine

WORKDIR /app

COPY shared-auth /shared-auth
RUN cd /shared-auth && npm ci --omit=dev

COPY music-service/package*.json ./

RUN npm ci --omit=dev

COPY music-service .

EXPOSE 3003

CMD ["npm", "start"]
