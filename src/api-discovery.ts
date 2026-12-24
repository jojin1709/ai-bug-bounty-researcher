/**
 * API specification mapping: OpenAPI/Swagger documents become endpoints with
 * methods, parameters and inferred authentication requirements.
 */

import type { AuthRequirement, HttpMethod, ParameterSpec } from './models.ts';
import { HTTP_METHODS } from './models.ts';
import type { DiscoveredEndpoint } from './discovery.ts';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

interface OpenApiParam {
  name?: unknown;
  in?: unknown;
  required?: unknown;
  schema?: unknown;
}

function parameterSpecs(params: unknown): ParameterSpec[] {
  if (!Array.isArray(params)) return [];
  const out: ParameterSpec[] = [];
  for (const raw of params) {
    if (!isRecord(raw)) continue;
    const param = raw as OpenApiParam;
    const name = asString(param.name);
    const location = asString(param.in);
    if (!name || !location) continue;
    const mapped =
      location === 'path' || location === 'query' || location === 'header' || location === 'cookie'
        ? location
        : location === 'body'
          ? 'body'
          : null;
    if (!mapped) continue;
    const spec: ParameterSpec = { name, location: mapped };
    if (param.required === true) spec.required = true;
    if (isRecord(param.schema)) {
      const type = asString(param.schema.type);
      if (type) spec.schema = type;
    }
    out.push(spec);
  }
  return out;
}

function bodySpecs(requestBody: unknown): ParameterSpec[] {
  if (!isRecord(requestBody)) return [];
  const content = requestBody.content;
  if (!isRecord(content)) return [];
  const out: ParameterSpec[] = [];
  for (const [mimeType, media] of Object.entries(content)) {
    if (!isRecord(media) || !isRecord(media.schema)) continue;
    const schema = media.schema;
    const properties = isRecord(schema.properties) ? schema.properties : {};
    for (const [name, propSchema] of Object.entries(properties)) {
      const spec: ParameterSpec = { name, location: 'body' };
      if (mimeType.includes('json')) spec.schema = 'json';
      if (
        isRecord(propSchema) &&
        Array.isArray(schema.required) &&
        schema.required.includes(name)
      ) {
        spec.required = true;
      }
      out.push(spec);
    }
    const type = asString(schema.type);
    if (out.length === 0 && type) {
      out.push({ name: 'body', location: 'body', schema: type });
    }
  }
  return out;
}

function securityToAuth(security: unknown): AuthRequirement {
  if (!Array.isArray(security) || security.length === 0) return 'none';
  return 'unknown';
}

/** Join a server base URL and an operation path without dropping the base path. */
function joinServerUrl(serverUrl: string, normalizedPath: string): string {
  const base = serverUrl.replace(/\/+$/, '');
  const path = normalizedPath.startsWith('/') ? normalizedPath : `/${normalizedPath}`;
  return `${base}${path}`;
}

/**
 * Map an OpenAPI 3.x or Swagger 2.0 document to endpoints. The base URL comes
 * from the document itself (servers/host) when present, otherwise from the
 * caller-provided baseUrl.
 */
export function discoverFromOpenApi(spec: unknown, baseUrl?: string): DiscoveredEndpoint[] {
  if (!isRecord(spec)) throw new Error('OpenAPI document must be an object');
  const paths = spec.paths;
  if (!isRecord(paths)) throw new Error('OpenAPI document has no paths object');

  let serverUrl = baseUrl;
  if (Array.isArray(spec.servers)) {
    const first = spec.servers[0];
    if (isRecord(first) && typeof first.url === 'string') {
      serverUrl = first.url;
    }
  } else if (typeof spec.host === 'string') {
    const schemes = Array.isArray(spec.schemes) ? spec.schemes : ['https'];
    const scheme = typeof schemes[0] === 'string' ? schemes[0] : 'https';
    const basePath = typeof spec.basePath === 'string' ? spec.basePath : '';
    serverUrl = `${scheme}://${spec.host}${basePath}`;
  }

  const globalAuth = securityToAuth(spec.security);
  const out: DiscoveredEndpoint[] = [];
  for (const [rawPath, pathItem] of Object.entries(paths)) {
    if (!isRecord(pathItem)) continue;
    const sharedParams = parameterSpecs(pathItem.parameters);
    for (const [rawMethod, operation] of Object.entries(pathItem)) {
      const method = rawMethod.toUpperCase() as HttpMethod;
      if (!HTTP_METHODS.includes(method) || !isRecord(operation)) continue;
      const opParams = parameterSpecs(operation.parameters);
      const body = bodySpecs(operation.requestBody);
      const params = [...sharedParams, ...opParams, ...body];
      const deduped = params.filter(
        (param, index) =>
          params.findIndex((p) => p.name === param.name && p.location === param.location) === index,
      );
      const auth =
        operation.security !== undefined ? securityToAuth(operation.security) : globalAuth;
      const normalizedPath = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
      const summary = asString(operation.summary) ?? asString(operation.operationId);
      const discovered: DiscoveredEndpoint = {
        method,
        normalizedPath,
        source: 'openapi',
        params: deduped,
        auth,
      };
      if (serverUrl) {
        try {
          const parsed = new URL(serverUrl);
          discovered.url = joinServerUrl(serverUrl, normalizedPath);
          discovered.host = parsed.host;
        } catch {
          // Keep the template path when the server URL is not absolute.
        }
      }
      if (summary) {
        discovered.featureName = summary;
        discovered.description = asString(operation.description) ?? '';
      }
      if (auth !== 'none') {
        discovered.description = [discovered.description, `Authentication: ${auth}`]
          .filter((part) => part && part.length > 0)
          .join(' ');
      }
      out.push(discovered);
    }
  }
  return out;
}
