FROM node:22-alpine

WORKDIR /app

COPY shared-auth /shared-auth
RUN cd /shared-auth && npm ci --omit=dev

COPY shopping-service/package*.json ./

RUN npm ci --omit=dev

COPY shopping-service .

EXPOSE 3001

CMD ["npm", "start"]
