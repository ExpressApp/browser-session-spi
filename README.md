# Browser Session SPI

REST-провайдер для Keycloak от **24.0.0** до **26.8.2** включительно. Сервер приложения получает одноразовый challenge по действующему access token пользователя. Браузер обменивает его на SSO-сессию Keycloak с помощью digest или исходного токена.

Для поддерживаемых версий используется один JAR. В Keycloak **26.6.0–26.6.2** доступен сценарий `Bearer` с `client_secret_post`. В этих патчах сервер возвращает `401` на `client_secret_basic` ещё до вызова провайдера и выполняет предварительную проверку DPoP proof, поэтому обмен challenge с `DPoP` тоже отклоняется. Полный сценарий в ветке 26.6 работает начиная с **26.6.3**. [Регрессия Keycloak #49611](https://github.com/keycloak/keycloak/issues/49611) · [Исправление в 26.6.3](https://www.keycloak.org/2026/06/keycloak-2663-released)

## Сборка

Нужны JDK 17 или новее и Maven 3.6.3 или новее. Сборка по умолчанию использует API Keycloak 24.0.0 и создаёт байткод Java 17. Для запуска используйте версию Java, которую поддерживает ваш сервер.

```bash
mvn clean verify
```

Готовый JAR появится в `target/browser-session-spi-0.1.0-SNAPSHOT.jar`.

## Установка

1. Скопируйте JAR в каталог `providers/` установки Keycloak.
2. Выполните `bin/kc.sh build` и запустите сервер. Для DPoP на Keycloak 24, 25 и 26.0–26.3 соберите сервер командой `bin/kc.sh build --features=dpop`. Начиная с 26.4 DPoP включён по умолчанию. [Поддержка DPoP в Keycloak 26.4](https://www.keycloak.org/2025/10/dpop-support-26-4)
3. Включите **Client authentication** у OIDC-клиента CTS. В Admin Console откройте маппер **SSO token validation**, включите **Browser session enabled** и задайте `aud` и `azp` по [примеру для smartapp](#настройка-клиента-в-admin-console). Отдельный запрос к Admin REST API не требуется.

   <details>
   <summary>Пример для старого маппера без поля browser-session.enabled</summary>

   Если в конфигурации маппера нет ключа `browser-session.enabled`, расширение читает одноимённый атрибут клиента. Пример для Bash с `curl` и `jq` получает конфигурацию клиента через [Keycloak Admin REST API](https://www.keycloak.org/docs-api/latest/rest-api/index.html#_clients), меняет только этот атрибут и отправляет обновлённую конфигурацию.

   В `ADMIN_TOKEN` передайте access token с правами на чтение и изменение клиента. Для `CLIENT_UUID` используйте внутренний UUID клиента из адресной строки Admin Console при открытии его настроек. Он отличается от значения **Client ID**.

   ```bash
   KEYCLOAK_URL="https://keycloak.example.com"
   REALM="example"
   CLIENT_UUID="6c08403a-409a-4b20-a393-507e72629a04"
   client_url="$KEYCLOAK_URL/admin/realms/$REALM/clients/$CLIENT_UUID"
   auth="Authorization: Bearer $ADMIN_TOKEN"

   client=$(curl -fsS -H "$auth" "$client_url") &&
     updated=$(jq -e '.attributes["browser-session.enabled"] = "true"' <<< "$client") &&
     curl -fsS -X PUT "$client_url" -H "$auth" -H 'Content-Type: application/json' \
       --data-binary @- -w 'HTTP %{http_code}\n' <<< "$updated"
   ```

   При успешном обновлении Keycloak вернёт `HTTP 204` без тела ответа.

   </details>

4. Если браузер обращается к Keycloak с другого origin, добавьте этот origin в **Web origins** клиента. Браузер должен разрешать установку cookie Keycloak с этого origin.

Challenge по умолчанию действует до 60 секунд и истекает вместе с access token, если токен истекает раньше. Срок в секундах настраивается параметром `--spi-realm-restapi-extension-sso-challenge-ttl=60` при запуске сервера.

## Настройка клиента в Admin Console

Пример для клиента с **Client ID** `smartapp` и ожидаемой аудиторией `bootstrap`.

1. В нужном realm откройте **Clients → smartapp → Client scopes → smartapp-dedicated → Mappers**.
2. Откройте существующий маппер типа **SSO token validation**. Для создания выберите **Configure a new mapper → SSO token validation**. Если в списке уже есть другие мапперы, выберите **Add mapper → By configuration → SSO token validation**.
3. Заполните поля по таблице и нажмите **Save**.

| Поле | Пример | Назначение |
| --- | --- | --- |
| **Name** | `SSO token validation` | Имя маппера в списке. |
| **Browser session enabled** | **On** | Разрешает клиенту создавать браузерные сессии. По умолчанию **Off**. |
| **Expected audience (aud)** | `bootstrap` | Обязательная аудитория access token. |
| **Allowed CTS client (azp)** | `smartapp` | Точный `client_id` клиента, который аутентифицируется при вызове `/sso/init`. |

Переключатель сохраняется в `config` маппера под ключом `browser-session.enabled`. Его значение имеет приоритет над одноимённым атрибутом клиента. **Off** блокирует `/sso/init` и обмен уже выданных challenge на `/sso/challenge` с ошибкой `403 unauthorized_client`. Изменения применяются без перезапуска Keycloak.

При обновлении старого маппера без этого ключа продолжает действовать атрибут клиента. Если ключ отсутствует в обоих местах, доступ закрыт. При первом редактировании старого маппера явно выберите нужное положение переключателя перед сохранением.

## Настройка проверки aud и azp

Для каждого клиента нужна ровно одна такая настройка в его **dedicated** scope. Общие и optional client scopes не задают политику проверки. Маппер предоставляет стандартную форму административной панели и хранит параметры валидатора; он не изменяет claims выпускаемых токенов.

На `/sso/init` и `/sso/challenge` расширение проверяет оба claims. Строка `aud` должна точно совпадать с настройкой; массив `aud` должен содержать это значение. `azp` должен точно совпадать с настройкой и `client_id` аутентифицированного клиента. Регистр значим. Отсутствующие claims, неподходящие значения, отсутствующая, неполная или дублирующаяся настройка приводят к `401 invalid_token`. Административная форма отклоняет пустые значения и вторую политику для того же клиента.

Чтобы выпускать токены именно для bootstrap-сценария, создайте отдельный OIDC client scope, например `sso-bootstrap`. В его **Mappers** добавьте стандартный **Audience**: **Included Custom Audience** = `bootstrap` (или ваше ожидаемое значение), **Add to access token** = **On**. Подключите scope к клиенту CTS как **Optional** и запрашивайте `scope=openid sso-bootstrap` при получении bootstrap-токена. Для Authorization Code Flow scope передаётся в запросе авторизации. Обычный токен без нужного `aud` не подходит для SSO.

## Получение challenge

`POST /realms/{realm}/sso/init` принимает `application/x-www-form-urlencoded`. Вызов выполняется с сервера приложения, где хранится `client_secret`.

| Поле | Значение |
| --- | --- |
| `client_id`, `client_secret` | Для `client_secret_post` передаются в форме. Для `client_secret_basic` передаются через `Authorization: Basic …`. |
| `token` | Access token пользователя из того же realm с настроенными bootstrap `aud` и CTS `azp`, выданный аутентифицированному клиенту. |
| `token_type` | `Bearer` или `DPoP`. Регистр значения не важен. |
| `state` | Обязательная строка для сопоставления ответа на инициализацию. При обмене по digest в GET не передаётся. |
| `verifier` | Необязательная строка только для DPoP. Включает обмен по digest. Допустимы 43–128 символов из набора `A-Z a-z 0-9 - . _ ~`. |

Для DPoP получите привязанный access token через Authorization Code Flow с заголовком `DPoP` при обмене кода. Затем для `/sso/init` сформируйте отдельный proof для `POST` на этот URL. Proof содержит `ath` от переданного access token и подписывается ключом, к которому привязан токен. [Документация DPoP](https://www.keycloak.org/securing-apps/dpop)

Успешный ответ `200 OK` содержит `challenge`, `expires_in` в секундах и исходный `state`.

```json
{
  "challenge": "1BWxqzEW9FjQASoANG4oETIlZIBlGcI-FbZf0iiR6OA",
  "expires_in": 60,
  "state": "request-123"
}
```

## Обмен challenge в браузере

### DPoP с verifier

Для каждого вызова `POST /sso/init` сгенерируйте новый `verifier`, например 32 случайных байта в Base64URL без дополнения. Передайте его в форме вместе с токеном, `token_type=DPoP` и `state`. Как и раньше, нужны аутентификация клиента и заголовок `DPoP` с proof для POST.

После проверки клиента, токена и proof сервер атомарно резервирует `verifier` для одного challenge в пределах realm. При потере ответа на POST начните новую операцию с новым `verifier` и новым proof. Повторный вызов с тем же `verifier` вернёт `401 Unauthorized` и следующий JSON, даже если изменился `state` или токен.

```json
{
  "error": "invalid_grant",
  "error_description": "Verifier has already been used"
}
```

Погашение или истечение challenge не снимает запрет на повторную инициализацию. Keycloak хранит отдельную отметку по хэшу от digest в `SingleUseObjectProvider`. Срок хранения равен большему из двух интервалов — оставшемуся времени жизни токена и настройке `SSO Session Max` realm на момент инициализации. После удаления отметки сервер не хранит историю использованных значений.

Для вычисления `digest` используется формула [S256 из RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636#section-4.2). Здесь порядок передачи значений отличается от стандартного PKCE. Сервер принимает исходный verifier при инициализации, затем браузер предъявляет его хэш.

```text
digest = BASE64URL(SHA256(ASCII(verifier)))   # без символов =
GET /realms/{realm}/sso/challenge?challenge=<challenge>&digest=<digest>
```

Браузеру нужны только `challenge` и `digest`. Не передавайте `state`, `Authorization` и `DPoP`. Два режима обмена взаимоисключающие.

```js
const url = new URL(`realms/${encodeURIComponent(realm)}/sso/challenge`, keycloakUrl);
url.search = new URLSearchParams({ challenge, digest });
const response = await fetch(url, { credentials: "include", referrerPolicy: "no-referrer" });
```

**Оба параметра вместе дают право создать сессию.** Используйте HTTPS, исключите query string из журналов прокси, сервера и аналитики. Для запросов из другого origin используйте `fetch` с разрешённого Web origin. Межсайтовые переходы без `Origin`, отмеченные браузером как `cross-site` или `same-site`, отклоняются.

В одноразовой записи Keycloak хранит идентификаторы клиента, сессии и токена, время, issuer и проверенные значения политики. Ключ записи привязан к realm и хэшу пары `challenge` и `digest`. Исходный токен и verifier в запись не попадают. При обмене проверяются активность сессии, отзыв токена и политика клиента. Неверный digest не погашает challenge. После успешного обмена повторный запрос вернёт `400 invalid_grant`.

### Обмен без verifier

`GET /realms/{realm}/sso/challenge` принимает `state` и `challenge` в query string, а в `Authorization` передаётся тот же access token со схемой `Bearer` или `DPoP`. Для DPoP нужен новый proof для `GET` на URL `/sso/challenge` без query string.

```js
const url = new URL(`realms/${encodeURIComponent(realm)}/sso/challenge`, keycloakUrl);
url.search = new URLSearchParams({ state, challenge });

const response = await fetch(url, {
  credentials: "include",
  headers: { Authorization: `Bearer ${accessToken}` },
});
```

В примере `keycloakUrl` — базовый URL установки Keycloak с завершающим `/`. При `200 OK` браузер получает штатные `KEYCLOAK_IDENTITY` и `KEYCLOAK_SESSION` и дополнительную `HttpOnly` cookie `KC_SSO_SESSION` с ID новой сессии пользователя. На HTTPS у `KC_SSO_SESSION` также установлены `Secure` и `SameSite=None`. Новый сеанс имеет собственный жизненный цикл Keycloak и сохраняет время исходной аутентификации.

Ошибки содержат JSON с полем `error`. При повторном использовании `verifier` на `POST /sso/init` сервер возвращает `401 invalid_grant` с полем `error_description`. На `GET /sso/challenge` ответ `400 invalid_grant` означает, что challenge истёк, уже был погашен или не совпал с digest либо с токеном и `state`. Ошибки проверки секретного ключа клиента или токена также возвращают `401`. Код `403` означает, что у клиента или origin нет доступа к операции либо realm требует HTTPS.

## Проверка совместимости

Один JAR, собранный с API Keycloak 24.0.0 и байткодом Java 17, проверяется на Keycloak **24.0.0, 25.0.6, 26.0.0 и 26.8.2**. Эта матрица запускается в GitHub Actions при push и pull request. Команда `mvn clean verify` также запускает модульные проверки строкового и массивного `aud`, отсутствующих и неподходящих claims и неполной или неоднозначной настройки.

Тест запускает копию распакованного дистрибутива на локальном HTTPS с базой в памяти. Он проверяет регистрацию полей в административной панели, сохранение и изменение политики `aud`/`azp`, отказ без настройки и с неподходящими claims на обоих endpoint, обе схемы аутентификации клиента, CORS, вход по cookie, DPoP, одноразовость и срок жизни challenge, а также отзыв доступа после завершения исходной сессии. Для запуска нужны Python 3, пакеты `requests` и `cryptography` и Java для проверяемой версии Keycloak.

```bash
python3 tests/sso_compatibility.py /path/to/keycloak-26.8.2 target/browser-session-spi-0.1.0-SNAPSHOT.jar
```

[REST-провайдеры Keycloak](https://www.keycloak.org/docs/latest/server_development/#_providers) · [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html)
