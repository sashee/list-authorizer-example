import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import cedar from '@cedar-policy/cedar-wasm/nodejs';

const policies = {
  staticPolicies: `
permit (
  principal == App::User::"user",
  action == App::Action::"getTicket",
  resource is App::Ticket
)
when {
  resource.sensitive == false &&
  resource in App::Project::"project1"
};

permit (
  principal == App::User::"admin",
  action == App::Action::"getTicket",
  resource is App::Ticket
);

permit (
  principal == App::User::"user",
  action == App::Action::"listTickets",
  resource == App::Project::"project1"
)
when {
  context.sensitive == false
};

permit (
  principal == App::User::"admin",
  action == App::Action::"listTickets",
  resource is App::Project
);
`,
};

const seedTickets = [
  {
    id: 'ticket1',
    project_id: 'project1',
    created_at: '2026-01-03T00:00:00.000Z',
    client: 'client1',
    title: 'Database CPU alarm',
    sensitive: 0,
  },
  {
    id: 'ticket2',
    project_id: 'project1',
    created_at: '2026-01-10T00:00:00.000Z',
    client: 'client2',
    title: 'Sensitive incident',
    sensitive: 1,
  },
  {
    id: 'ticket3',
    project_id: 'project1',
    created_at: '2026-01-20T00:00:00.000Z',
    client: 'client1',
    title: 'Disk space warning',
    sensitive: 0,
  },
  {
    id: 'ticket4',
    project_id: 'project2',
    created_at: '2026-01-05T00:00:00.000Z',
    client: 'client3',
    title: 'Project 2 public-looking ticket',
    sensitive: 0,
  },
];

const seedProjects = [
  {
    id: 'project1',
    name: 'Incident Response',
  },
  {
    id: 'project2',
    name: 'Restricted Response',
  },
];

const json = (response, statusCode, body) => {
  response.writeHead(statusCode, { 'content-type': 'application/json' });
  response.end(JSON.stringify(body, null, 2));
};

const entity = (type, id) => ({ type, id });

const ticketEntity = (ticket) => ({
  uid: entity('App::Ticket', ticket.id),
  attrs: {
    sensitive: Boolean(ticket.sensitive),
    projectId: ticket.project_id,
    client: ticket.client,
    createdAt: ticket.created_at,
  },
  parents: [entity('App::Project', ticket.project_id)],
});

const projectEntity = (project) => ({
  uid: entity('App::Project', project.id),
  attrs: {
    name: project.name,
  },
  parents: [],
});

const authorize = ({ user, action, resource, context = {}, entities = [] }) => {
  const result = cedar.isAuthorized({
    principal: entity('App::User', user),
    action: entity('App::Action', action),
    resource,
    context,
    policies,
    entities,
  });

  if (result.type === 'failure') {
    throw new Error(result.errors.map((error) => error.message).join('\n'));
  }

  return result.response.decision === 'allow';
};

const canGetTicket = (user, ticket) => authorize({
  user,
  action: 'getTicket',
  resource: entity('App::Ticket', ticket.id),
  entities: [ticketEntity(ticket)],
});

const canListTickets = ({ user, project, sensitive }) => authorize({
  user,
  action: 'listTickets',
  resource: entity('App::Project', project.id),
  context: { sensitive },
  entities: [projectEntity(project)],
});

const publicTicket = (ticket) => ({
  id: ticket.id,
  projectId: ticket.project_id,
  createdAt: ticket.created_at,
  client: ticket.client,
  title: ticket.title,
  sensitive: Boolean(ticket.sensitive),
});

const createDb = () => {
  const db = new DatabaseSync(':memory:');

  db.exec(`
CREATE TABLE projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL
);

CREATE TABLE tickets (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  client TEXT NOT NULL,
  title TEXT NOT NULL,
  sensitive INTEGER NOT NULL CHECK (sensitive IN (0, 1))
);

CREATE INDEX tickets_project_created_id_idx
ON tickets (project_id, created_at, id);
`);

  const insertProject = db.prepare(`
INSERT INTO projects (id, name)
VALUES (?, ?)
`);

  seedProjects.forEach((project) => {
    insertProject.run(project.id, project.name);
  });

  const insert = db.prepare(`
INSERT INTO tickets (id, project_id, created_at, client, title, sensitive)
VALUES (?, ?, ?, ?, ?, ?)
`);

  seedTickets.forEach((ticket) => {
    insert.run(
      ticket.id,
      ticket.project_id,
      ticket.created_at,
      ticket.client,
      ticket.title,
      ticket.sensitive,
    );
  });

  return db;
};

const getProjectById = (db, projectId) => db
  .prepare('SELECT id, name FROM projects WHERE id = ?')
  .get(projectId);

const getTicketById = (db, ticketId) => db
  .prepare('SELECT id, project_id, created_at, client, title, sensitive FROM tickets WHERE id = ?')
  .get(ticketId);

const parsePositiveInt = (value, fallback) => {
  if (value === null) {
    return fallback;
  }

  const parsed = Number.parseInt(value, 10);
  return Number.isInteger(parsed) && parsed > 0 ? Math.min(parsed, 100) : fallback;
};

const parseBoolean = (value) => {
  if (value === 'true') {
    return true;
  }

  if (value === 'false') {
    return false;
  }

  return null;
};

const encodeToken = (ticket) => Buffer
  .from(JSON.stringify({ createdAt: ticket.created_at, id: ticket.id }))
  .toString('base64url');

const decodeToken = (token) => {
  if (token === null) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(token, 'base64url').toString('utf8'));
    return typeof parsed.createdAt === 'string' && typeof parsed.id === 'string'
      ? parsed
      : null;
  } catch {
    return null;
  }
};

const getFilters = (projectId, searchParams) => ({
  projectId,
  dateFrom: searchParams.get('dateFrom'),
  dateTo: searchParams.get('dateTo'),
  client: searchParams.get('client'),
});

const matchProjectTicketsPath = (pathname) => pathname.match(/^\/(v[0-2])\/project\/([^/]+)\/tickets$/);

const matchTicketPath = (pathname) => pathname.match(/^\/(v[0-2])\/tickets\/([^/]+)$/);

const addCommonFilters = ({ filters, where, params }) => {
  where.push('project_id = ?');
  params.push(filters.projectId);

  if (filters.dateFrom !== null) {
    where.push('created_at >= ?');
    params.push(filters.dateFrom);
  }

  if (filters.dateTo !== null) {
    where.push('created_at <= ?');
    params.push(filters.dateTo);
  }

  if (filters.client !== null) {
    where.push('client = ?');
    params.push(filters.client);
  }
};

const queryTickets = ({ db, filters, limit = null, token = null, sensitive = null }) => {
  const where = [];
  const params = [];

  addCommonFilters({ filters, where, params });

  if (sensitive !== null) {
    where.push('sensitive = ?');
    params.push(sensitive ? 1 : 0);
  }

  if (token !== null) {
    where.push('(created_at > ? OR (created_at = ? AND id > ?))');
    params.push(token.createdAt, token.createdAt, token.id);
  }

  const limitSql = limit === null ? '' : 'LIMIT ?';
  const sql = `
SELECT id, project_id, created_at, client, title, sensitive
FROM tickets
WHERE ${where.join(' AND ')}
ORDER BY created_at ASC, id ASC
${limitSql}
`;

  return db.prepare(sql).all(...(limit === null ? params : [...params, limit]));
};

const listV0 = ({ db, request, response, url, projectId }) => {
  const user = request.headers['x-user'] ?? 'user';
  const filters = getFilters(projectId, url.searchParams);
  const tickets = queryTickets({ db, filters })
    .filter((ticket) => canGetTicket(user, ticket))
    .map(publicTicket);

  json(response, 200, { tickets });
};

const listV1 = ({ db, request, response, url, projectId }) => {
  const user = request.headers['x-user'] ?? 'user';
  const filters = getFilters(projectId, url.searchParams);
  const limit = parsePositiveInt(url.searchParams.get('limit'), 20);
  const token = decodeToken(url.searchParams.get('nextToken'));

  if (url.searchParams.has('nextToken') && token === null) {
    json(response, 400, { error: 'Invalid nextToken' });
    return;
  }

  const rawTickets = queryTickets({ db, filters, limit, token });
  const tickets = rawTickets
    .filter((ticket) => canGetTicket(user, ticket))
    .map(publicTicket);
  const nextToken = rawTickets.length === limit ? encodeToken(rawTickets.at(-1)) : null;

  json(response, 200, nextToken === null ? { tickets } : { tickets, nextToken });
};

const listV2 = ({ db, request, response, url, projectId }) => {
  const user = request.headers['x-user'] ?? 'user';
  const project = getProjectById(db, projectId);

  if (project === undefined) {
    json(response, 404, { error: 'Project not found' });
    return;
  }

  const filters = getFilters(projectId, url.searchParams);
  const limit = parsePositiveInt(url.searchParams.get('limit'), 20);
  const token = decodeToken(url.searchParams.get('nextToken'));
  const requestedSensitive = parseBoolean(url.searchParams.get('sensitive'));
  const sensitive = user === 'admin' && requestedSensitive === null ? null : requestedSensitive;

  if (url.searchParams.has('nextToken') && token === null) {
    json(response, 400, { error: 'Invalid nextToken' });
    return;
  }

  if (sensitive === null && user !== 'admin') {
    json(response, 400, { error: 'Normal users must specify sensitive=false' });
    return;
  }

  if (!canListTickets({ user, project, sensitive })) {
    json(response, 403, { error: 'Unauthorized' });
    return;
  }

  const rawTickets = queryTickets({ db, filters, limit, token, sensitive });
  const tickets = rawTickets.map(publicTicket);
  const nextToken = rawTickets.length === limit ? encodeToken(rawTickets.at(-1)) : null;

  json(response, 200, nextToken === null ? { tickets } : { tickets, nextToken });
};

const getTicketDirect = ({ db, request, response, ticketId }) => {
  const user = request.headers['x-user'] ?? 'user';
  const ticket = getTicketById(db, ticketId);

  if (ticket === undefined) {
    json(response, 404, { error: 'Ticket not found' });
    return;
  }

  if (!canGetTicket(user, ticket)) {
    json(response, 403, { error: 'Unauthorized' });
    return;
  }

  json(response, 200, { ticket: publicTicket(ticket) });
};

const getTicketViaListAuth = ({ db, request, response, ticketId }) => {
  const user = request.headers['x-user'] ?? 'user';
  const ticket = getTicketById(db, ticketId);

  if (ticket === undefined) {
    json(response, 404, { error: 'Ticket not found' });
    return;
  }

  const project = getProjectById(db, ticket.project_id);

  if (project === undefined) {
    json(response, 404, { error: 'Project not found' });
    return;
  }

  if (!canListTickets({ user, project, sensitive: Boolean(ticket.sensitive) })) {
    json(response, 403, { error: 'Unauthorized' });
    return;
  }

  json(response, 200, { ticket: publicTicket(ticket) });
};

export const createServer = () => {
  const db = createDb();

  return http.createServer((request, response) => {
    const url = new URL(request.url, 'http://localhost');
    const projectTicketsMatch = matchProjectTicketsPath(url.pathname);
    const ticketMatch = matchTicketPath(url.pathname);

    try {
      if (request.method !== 'GET') {
        json(response, 405, { error: 'Method not allowed' });
        return;
      }

      if (projectTicketsMatch !== null) {
        const [, version, projectId] = projectTicketsMatch;

        if (getProjectById(db, projectId) === undefined) {
          json(response, 404, { error: 'Project not found' });
          return;
        }

        if (version === 'v0') {
          listV0({ db, request, response, url, projectId });
          return;
        }

        if (version === 'v1') {
          listV1({ db, request, response, url, projectId });
          return;
        }

        listV2({ db, request, response, url, projectId });
        return;
      }

      if (ticketMatch !== null) {
        const [, version, ticketId] = ticketMatch;

        if (version === 'v2') {
          getTicketViaListAuth({ db, request, response, ticketId });
          return;
        }

        getTicketDirect({ db, request, response, ticketId });
        return;
      }

      json(response, 404, { error: 'Not found' });
    } catch (error) {
      json(response, 500, { error: error.message });
    }
  });
};

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number.parseInt(process.env.PORT ?? '3000', 10);
  createServer().listen(port, () => {
    console.log(`Listening on http://localhost:${port}`);
  });
}
