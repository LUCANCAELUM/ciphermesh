import express, { type Request, type Response } from 'express';
import path from 'node:path';
import { GoogleGenAI } from '@google/genai';

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const PUBLIC_DIR = path.resolve(process.cwd(), 'public');

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));

function isSafeHttpsEndpoint(rawUrl: string): boolean {
  if (!rawUrl) return true;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '0.0.0.0' ||
      host === '::1' ||
      host === '[::1]' ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      host.startsWith('169.254.') ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

app.get('/api/health', (_req: Request, res: Response) => {
  res.setHeader('Cache-Control', 'no-store');
  res.json({ ok: true });
});

interface AgentPromptBody {
  agentName?: string;
  provider?: string;
  model?: string;
  baseUrl?: string;
  apiKey?: string;
  systemPrompt?: string;
  prompt?: string;
}

app.post('/api/ai-agent', async (req: Request, res: Response) => {
  res.setHeader('Cache-Control', 'no-store');
  const body = (req.body || {}) as AgentPromptBody;
  const provider = String(body.provider || 'gemini').trim().toLowerCase();
  const agentName = String(body.agentName || 'Agent').trim();
  const prompt = String(body.prompt || '').trim();
  const systemPrompt = String(body.systemPrompt || '').trim();
  const baseUrl = String(body.baseUrl || '').trim().replace(/\/+$/, '');
  const rawKey = String(body.apiKey || '').trim();

  if (!prompt) {
    res.status(400).json({ ok: false, error: 'Enter a prompt for the agent' });
    return;
  }

  if (baseUrl && !isSafeHttpsEndpoint(baseUrl)) {
    res.status(400).json({ ok: false, error: 'Custom endpoint URL must be a public HTTPS URL' });
    return;
  }

  const defaultModels: Record<string, string> = {
    gemini: 'gemini-2.5-flash',
    openai: 'gpt-4o-mini',
    anthropic: 'claude-3-5-sonnet-latest',
    groq: 'llama-3.3-70b-versatile',
    openrouter: 'openai/gpt-4o-mini',
    custom: 'gpt-4o-mini',
  };
  const model = String(body.model || '').trim() || defaultModels[provider] || 'gpt-4o-mini';

  try {
    if (provider === 'gemini') {
      const serverKey = process.env.GEMINI_API_KEY || '';
      const useServerKey = !rawKey || rawKey.startsWith('cm_local_') || rawKey === 'SERVER_MANAGED';
      const resolvedKey = useServerKey ? serverKey : rawKey;
      if (!resolvedKey) {
        res.status(400).json({
          ok: false,
          error: 'No Gemini API key configured. Provide a key or configure GEMINI_API_KEY in Secrets.',
        });
        return;
      }

      const ai = new GoogleGenAI({ apiKey: resolvedKey });
      const response = await ai.models.generateContent({
        model,
        contents: prompt,
        config: systemPrompt ? { systemInstruction: systemPrompt } : undefined,
      });

      const reply = (response.text || '').trim() || 'No text returned';
      res.json({ ok: true, reply, agentName, model });
      return;
    }

    if (!rawKey || rawKey.startsWith('cm_local_')) {
      res.status(400).json({
        ok: false,
        error: `Provide a valid API key for provider "${provider}".`,
      });
      return;
    }

    if (provider === 'anthropic') {
      const endpoint = `${baseUrl || 'https://api.anthropic.com'}/v1/messages`;
      const payload: Record<string, unknown> = {
        model,
        max_tokens: 1024,
        messages: [{ role: 'user', content: prompt }],
      };
      if (systemPrompt) {
        payload.system = systemPrompt;
      }

      const upstream = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': rawKey,
          'anthropic-version': '2023-06-01',
          'Cache-Control': 'no-store',
        },
        body: JSON.stringify(payload),
      });

      const text = await upstream.text();
      if (!upstream.ok) {
        res.status(upstream.status).json({
          ok: false,
          error: `Anthropic API error (${upstream.status}): ${text.slice(0, 200)}`,
        });
        return;
      }
      const json = JSON.parse(text) as { content?: Array<{ text?: string }> };
      const reply = (json.content?.[0]?.text || '').trim() || 'No text returned';
      res.json({ ok: true, reply, agentName, model });
      return;
    }

    const defaultBases: Record<string, string> = {
      groq: 'https://api.groq.com/openai',
      openrouter: 'https://openrouter.ai/api',
      openai: 'https://api.openai.com',
    };
    const rootBase = baseUrl || defaultBases[provider] || 'https://api.openai.com';
    const endpoint = rootBase.endsWith('/v1')
      ? `${rootBase}/chat/completions`
      : `${rootBase}/v1/chat/completions`;

    const messages: Array<{ role: string; content: string }> = [];
    if (systemPrompt) {
      messages.push({ role: 'system', content: systemPrompt });
    }
    messages.push({ role: 'user', content: prompt });

    const upstream = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${rawKey}`,
        'Cache-Control': 'no-store',
      },
      body: JSON.stringify({ model, messages }),
    });

    const text = await upstream.text();
    if (!upstream.ok) {
      res.status(upstream.status).json({
        ok: false,
        error: `Provider error (${upstream.status}): ${text.slice(0, 200)}`,
      });
      return;
    }
    const json = JSON.parse(text) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const reply = (json.choices?.[0]?.message?.content || '').trim() || 'No text returned';
    res.json({ ok: true, reply, agentName, model });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Agent request failed';
    res.status(500).json({ ok: false, error: message });
  }
});

app.use(express.static(PUBLIC_DIR, { extensions: ['html'] }));

app.use((_req: Request, res: Response) => {
  res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

app.listen(PORT, HOST, () => {
  console.log(`CipherMesh listening on http://${HOST}:${PORT}`);
});
