import https-client show Client
import net
main args/List:
  if args.size > 999:
    c := Client net.open
    ws := c.web-socket --uri="wss://example.com/ws"
    ws.send-text "hi"
    print ws.receive
    ws.close
    c.close
