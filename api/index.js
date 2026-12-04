module.exports = function apiRouter(req, res) {
  const raw = req.query && req.query.path;
  const path = (Array.isArray(raw) ? raw.join("/") : String(raw || "")).replace(/^\/+|\/+$/g, "");
  return require("./_lib/handler")(req, res, path);
};
