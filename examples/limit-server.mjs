import http from 'node:http';

const port = Number(process.env.PORT ?? 3000);
const limit = Number(process.env.LIMIT ?? 4096);

const server = http.createServer((request, response) => {
  const authorization = request.headers.authorization ?? '';
  const line = Buffer.byteLength(`authorization: ${authorization}\r\n`);
  if (line > limit) {
    response.writeHead(431, { 'content-type': 'text/plain' });
    response.end('Request Header Fields Too Large');
    return;
  }
  response.writeHead(200, { 'content-type': 'application/json' });
  response.end('{"ok":true}');
});

server.listen(port, '127.0.0.1', () => {
  process.stdout.write(`limit server on http://127.0.0.1:${port} rejecting authorization lines over ${limit} bytes\n`);
});
