# Chat del equipo (IRC) — solo para copiar y pegar

Sirve para pegar **IPs, flags y comandos** entre las 5 laptops en la LAN, sin
WhatsApp/Telegram (prohibidos en la competencia) y sin internet ni cuentas.

> No es cifrado. Es para pegar texto del juego, **no** para secretos de verdad.

## 1. Un portátil hace de servidor (solo UNO)

En ese portátil (Kali/Linux), una sola vez:

```bash
sudo apt install -y ngircd
```

Y para levantar el chat:

```bash
bash teamchat/levantar.sh
```

Imprime la **IP** del portátil y queda corriendo. Comparte esa IP con el equipo.

## 2. Los demás solo se unen

Cada uno instala un cliente IRC. El más fácil y multiplataforma es **HexChat**:

- Descarga: https://hexchat.github.io/downloads.html

En HexChat:
1. Red nueva → **Añadir** → servidor: `IP_DEL_SERVIDOR/6667` (la IP del paso 1).
2. Quita la marca de "usar SSL" si estuviera.
3. Conectar.
4. Escribe: `/join #gcc`

Listo: todos escriben en `#gcc` y se copia/pega al instante.

> En Linux también vale: `sudo apt install -y hexchat` (o `weechat`, o `irssi`).

## Plan para Dubái

- Llegáis el **11**. Esa noche en el hotel: el del "servidor" corre `levantar.sh`,
  los demás instalan HexChat y hacen `/join #gcc`. Probáis que todos se ven.
- El **12** en la sala: mismo paso, pero con la IP de la red del juego.
