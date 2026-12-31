"""Чтение GitHub REST для проверок до подписания. Запись здесь не нужна."""
import json
import os
import subprocess
from http.client import HTTPException
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def api(path: str):
    """Только относительные пути репозитория. При любой ошибке проверка прерывается."""
    if not path.startswith("repos/") or any(c.isspace() or not c.isprintable() for c in path):
        raise ValueError("Недопустимый путь GitHub API")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token and not os.environ.get("GITHUB_ACTIONS"):
        # Локально сохраняем поддержку уже настроенного входа через gh.
        try:
            return json.loads(subprocess.check_output(["gh", "api", "--hostname", "github.com", path]))
        except (OSError, ValueError, subprocess.CalledProcessError):
            raise ValueError("Ошибка чтения через gh api") from None
    if not token:
        raise ValueError("Нет токена для чтения GitHub API")
    request = Request("https://api.github.com/" + path, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + token,
        "User-Agent": "DPpass-release-check",
    })
    try:
        # Не следуем за перенаправлениями с заголовком Authorization.
        with build_opener(_NoRedirect).open(request, timeout=30) as response:
            if response.status != 200:
                raise ValueError()
            return json.load(response)
    except (OSError, HTTPException, ValueError):
        raise ValueError("Не удалось прочитать ответ GitHub API") from None
