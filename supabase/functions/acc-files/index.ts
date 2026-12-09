import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const reply = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });
const TYPES: Record<string, string> = { "image/png": "png", "image/jpeg": "jpg", "image/gif": "gif", "image/webp": "webp" };
const ROOT = "accounts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const b = await req.json();
    const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
    const { data: me, error } = await db.rpc("acc_whoami", { payload: { username: b.username, password: b.password } });
    if (error || !me) return reply({ error: "Unauthorized" }, 401);
    if (!me.canAdd && !me.canEdit) return reply({ error: "You do not have permission for this action." }, 403);
    const bucket = db.storage.from("images");

    if (b.action === "list") {
      const sub = String(b.folder || "").split("/").filter((p) => p && p !== "." && p !== "..").join("/");
      const path = sub ? `${ROOT}/${sub}` : ROOT;
      const { data, error: e } = await bucket.list(path, { limit: 1000, sortBy: { column: "name", order: "asc" } });
      if (e) throw e;
      const items = (data || []).filter((f) => f.name !== ".emptyFolderPlaceholder").map((f) =>
        f.id
          ? { type: "file", name: f.name, url: bucket.getPublicUrl(`${path}/${f.name}`).data.publicUrl }
          : { type: "folder", name: f.name, path: sub ? `${sub}/${f.name}` : f.name }
      );
      if (sub) items.unshift({ type: "parent", name: ".. (Back)", path: sub.split("/").slice(0, -1).join("/") });
      return reply({ items, currentName: sub || "Images" });
    }

    if (b.action === "upload") {
      const ext = TYPES[b.type];
      if (!ext) return reply({ error: "Only PNG, JPG, GIF and WEBP images are allowed." }, 400);
      const bytes = Uint8Array.from(atob(String(b.data || "")), (c) => c.charCodeAt(0));
      if (!bytes.length || bytes.length > 5 * 1024 * 1024) return reply({ error: "Image must be smaller than 5 MB." }, 400);
      const base = String(b.name || "image").replace(/\.[^.]*$/, "").replace(/[^A-Za-z0-9_-]+/g, "-").slice(0, 60) || "image";
      const path = `${ROOT}/${base}-${crypto.randomUUID().slice(0, 8)}.${ext}`;
      const { error: e } = await bucket.upload(path, bytes, { contentType: b.type });
      if (e) throw e;
      return reply({ url: bucket.getPublicUrl(path).data.publicUrl });
    }

    return reply({ error: "Unknown action" }, 400);
  } catch (e) {
    return reply({ error: (e as Error).message }, 500);
  }
});
