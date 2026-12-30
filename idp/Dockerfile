FROM node:22-alpine

WORKDIR /app

COPY shared-auth /shared-auth
RUN cd /shared-auth && npm ci --omit=dev

COPY idp/package*.json ./

RUN npm ci --omit=dev

COPY idp .

EXPOSE 3000

CMD ["npm", "start"]
