import { createServer } from './server.js';

const request = async (baseUrl, path, headers = { 'x-user': 'user' }) => {
  const response = await fetch(`${baseUrl}${path}`, { headers });
  const body = await response.json();
  return { status: response.status, body };
};

const print = async (baseUrl, label, path, headers) => {
  const result = await request(baseUrl, path, headers);
  console.log(`\n${label}`);
  console.log(`GET ${path}`);
  console.log(JSON.stringify(result, null, 2));
  return result;
};

const withToken = (path, token) => `${path}&nextToken=${encodeURIComponent(token)}`;

const run = async () => {
  const server = createServer();

  await new Promise((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });

  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    await print(
      baseUrl,
      'v0: no pagination, item-level authorization looks fine',
      '/v0/project/project1/tickets',
    );

    await print(
      baseUrl,
      'v1: getTicketById fetches the ticket and authorizes the ticket directly',
      '/v1/tickets/ticket1',
    );

    await print(
      baseUrl,
      'v1: getTicketById denies a sensitive ticket directly',
      '/v1/tickets/ticket2',
    );

    await print(
      baseUrl,
      'v1: getTicketById denies a non-sensitive ticket from project2',
      '/v1/tickets/ticket4',
    );

    const page1 = await print(
      baseUrl,
      'v1: page 1 returns the first visible ticket and a raw nextToken',
      '/v1/project/project1/tickets?limit=1',
    );

    const page2 = await print(
      baseUrl,
      'v1: page 2 leaks a hidden row: no tickets, but nextToken exists',
      withToken('/v1/project/project1/tickets?limit=1', page1.body.nextToken),
    );

    await print(
      baseUrl,
      'v1: page 3 returns the next visible ticket',
      withToken('/v1/project/project1/tickets?limit=1', page2.body.nextToken),
    );

    await print(
      baseUrl,
      'v1: probing a range with a sensitive ticket returns no tickets plus a token',
      '/v1/project/project1/tickets?limit=1&dateFrom=2026-01-04T00:00:00.000Z&dateTo=2026-01-12T00:00:00.000Z',
    );

    await print(
      baseUrl,
      'v1: probing an empty range returns no token',
      '/v1/project/project1/tickets?limit=1&dateFrom=2026-01-04T00:00:00.000Z&dateTo=2026-01-08T00:00:00.000Z',
    );

    await print(
      baseUrl,
      'v1: adding client=client1 does not find the sensitive ticket',
      '/v1/project/project1/tickets?limit=1&dateFrom=2026-01-10T00:00:00.000Z&dateTo=2026-01-10T00:00:00.000Z&client=client1',
    );

    await print(
      baseUrl,
      'v1: adding client=client2 reveals the sensitive ticket exists',
      '/v1/project/project1/tickets?limit=1&dateFrom=2026-01-10T00:00:00.000Z&dateTo=2026-01-10T00:00:00.000Z&client=client2',
    );

    await print(
      baseUrl,
      'v2: getTicketById fetches the ticket, fetches its project, then authorizes the list query',
      '/v2/tickets/ticket1',
    );

    await print(
      baseUrl,
      'v2: getTicketById denies the sensitive ticket through list authorization',
      '/v2/tickets/ticket2',
    );

    await print(
      baseUrl,
      'v2: getTicketById denies project2 through list authorization',
      '/v2/tickets/ticket4',
    );

    const fixedPage1 = await print(
      baseUrl,
      'v2: list authorization puts sensitive=false into the SQL query',
      '/v2/project/project1/tickets?sensitive=false&limit=1',
    );

    await print(
      baseUrl,
      'v2: next page continues over only authorized rows',
      withToken('/v2/project/project1/tickets?sensitive=false&limit=1', fixedPage1.body.nextToken),
    );

    await print(
      baseUrl,
      'v2: normal user cannot ask for sensitive=true',
      '/v2/project/project1/tickets?sensitive=true&limit=1',
    );

    await print(
      baseUrl,
      'v2: normal user cannot list project2 even with sensitive=false',
      '/v2/project/project2/tickets?sensitive=false&limit=1',
    );

    await print(
      baseUrl,
      'v2: admin can ask for sensitive=true',
      '/v2/project/project1/tickets?sensitive=true&limit=1',
      { 'x-user': 'admin' },
    );
  } finally {
    server.close();
  }
};

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
