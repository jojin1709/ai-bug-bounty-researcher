/**
 * Optional browser exploration via Playwright.
 *
 * Playwright is not a dependency of this project. When it is installed the
 * explorer drives a headless browser to observe real navigations, forms and
 * network requests; when it is not, the caller gets an explicit capability
 * result and can fall back to HTTP crawling.
 */

export interface BrowserCapability {
  available: boolean;
  reason: string;
  hint?: string;
}

export interface BrowserPage {
  url: string;
  title: string;
  links: string[];
  forms: Array<{ action: string; method: string; fields: string[] }>;
}

export interface BrowserNetworkRequest {
  method: string;
  url: string;
  resourceType: string;
}

export interface BrowserExploration {
  available: boolean;
  reason: string;
  pages: BrowserPage[];
  networkRequests: BrowserNetworkRequest[];
}

const PLAYWRIGHT_HINT =
  'Install with: npm install --no-save playwright && npx playwright install chromium';

export async function detectBrowser(): Promise<BrowserCapability> {
  const moduleName = 'playwright';
  try {
    await import(moduleName);
    return { available: true, reason: 'playwright is installed' };
  } catch {
    return {
      available: false,
      reason: 'playwright is not installed; falling back to HTTP-based exploration',
      hint: PLAYWRIGHT_HINT,
    };
  }
}

export interface ExploreOptions {
  maxPages?: number;
  timeoutMs?: number;
  scopeCheck?: (url: string) => boolean;
  username?: string;
  passwordFieldSelector?: string;
}

/**
 * Explore an application like a user: navigate, record in-scope network
 * requests, forms and links. Every recorded URL passes the caller's scope
 * check; out-of-scope requests are dropped from the result.
 */
export async function exploreWithBrowser(
  startUrl: string,
  options: ExploreOptions = {},
): Promise<BrowserExploration> {
  const capability = await detectBrowser();
  if (!capability.available) {
    return {
      available: false,
      reason: capability.reason,
      pages: [],
      networkRequests: [],
    };
  }
  const maxPages = options.maxPages ?? 5;
  const scopeCheck = options.scopeCheck ?? (() => true);
  const timeoutMs = options.timeoutMs ?? 20_000;

  const moduleName = 'playwright';
  const playwright = (await import(moduleName)) as unknown as {
    chromium: {
      launch(options: { headless: boolean; channel?: string }): Promise<{
        newPage(): Promise<{
          on(
            event: 'request',
            handler: (req: { method(): string; url(): string; resourceType(): string }) => void,
          ): void;
          goto(url: string, options: { timeout: number; waitUntil: string }): Promise<unknown>;
          title(): Promise<string>;
          $$eval(selector: string, fn: (nodes: unknown[]) => unknown): Promise<unknown>;
          close(): Promise<void>;
        }>;
        close(): Promise<void>;
      }>;
    };
  };

  let browser: Awaited<ReturnType<typeof playwright.chromium.launch>>;
  try {
    browser = await playwright.chromium.launch({ headless: true });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (!/Executable doesn't exist/.test(message)) {
      throw error;
    }
    // Newer Playwright launches the separate headless shell by default.
    // When only full Chromium was installed (`playwright install chromium`),
    // fall back to it in headless mode instead of failing discovery.
    browser = await playwright.chromium.launch({ headless: true, channel: 'chromium' });
  }
  const pages: BrowserPage[] = [];
  const networkRequests: BrowserNetworkRequest[] = [];
  try {
    const page = await browser.newPage();
    page.on('request', (req) => {
      const url = req.url();
      if (scopeCheck(url)) {
        networkRequests.push({ method: req.method(), url, resourceType: req.resourceType() });
      }
    });
    const queue = [startUrl];
    const visited = new Set<string>();
    while (queue.length > 0 && pages.length < maxPages) {
      const url = queue.shift();
      if (!url || visited.has(url) || !scopeCheck(url)) continue;
      visited.add(url);
      try {
        await page.goto(url, { timeout: timeoutMs, waitUntil: 'domcontentloaded' });
      } catch {
        continue;
      }
      const title = await page.title();
      const links = ((await page.$$eval('a[href]', (nodes) =>
        nodes
          .map((node) => (node as { href?: string }).href ?? '')
          .filter((href) => href.length > 0),
      )) ?? []) as string[];
      const forms = ((await page.$$eval('form', (nodes) =>
        nodes.map((node) => {
          const form = node as { action?: string; method?: string };
          const fields = Array.from(
            (
              node as { querySelectorAll(selector: string): ArrayLike<{ name?: string }> }
            ).querySelectorAll('input, textarea, select'),
          )
            .map((field) => field.name ?? '')
            .filter((name) => name.length > 0);
          return {
            action: form.action ?? '',
            method: (form.method ?? 'get').toUpperCase(),
            fields,
          };
        }),
      )) ?? []) as BrowserPage['forms'];
      pages.push({ url, title, links, forms });
      for (const link of links) {
        if (!visited.has(link) && scopeCheck(link)) queue.push(link);
      }
    }
    await page.close();
  } finally {
    await browser.close();
  }
  return { available: true, reason: 'playwright exploration completed', pages, networkRequests };
}
