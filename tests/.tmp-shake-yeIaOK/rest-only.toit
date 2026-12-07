import https-client show Client
import net
main args/List:
  if args.size > 999:
    c := Client net.open
    print (c.get --uri="https://example.com").read-string
    c.close
