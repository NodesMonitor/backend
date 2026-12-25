import http.client
import json


def send(token, chat, message, thread=None):
    # No redirect following, URL logging, HTTP debug output or raw API errors.
    client = http.client.HTTPSConnection("api.telegram.org", timeout=6)
    try:
        payload = {"chat_id": chat, "text": message, "link_preview_options": {"is_disabled": True}}
        if thread is not None:
            payload["message_thread_id"] = thread
        client.request(
            "POST",
            f"/bot{token}/sendMessage",
            json.dumps(payload),
            {"Content-Type": "application/json"},
        )
        response = client.getresponse()
        if response.status >= 500:
            return "Сбой Telegram", 1
        data = json.loads(response.read(65536))
        if response.status == 200 and data.get("ok") is True:
            return None, 0
        if response.status == 429:
            return "Лимит Telegram", max(1, int(data.get("parameters", {}).get("retry_after", 30)))
        if thread is not None and response.status == 400:
            return "Проверьте ID чата, ID топика и доступ бота к теме", 0
        return "Проверьте токен, ID чата и права бота", 0
    except (OSError, http.client.HTTPException, ValueError, TypeError, AttributeError):
        return "Ошибка соединения с Telegram", 1
    finally:
        client.close()
