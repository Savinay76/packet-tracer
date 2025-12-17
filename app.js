const express = require("express");
const DNSResolver = require("./components/dnsResolver");
const Router = require("./components/router");
const Firewall = require("./components/firewall");

const app = express();
app.use(express.json());

const dns = new DNSResolver("./configs/dns.json");
const router = new Router("./configs/routes.json");
const firewall = new Firewall("./configs/firewall.json");

app.post("/trace", (req, res) => {
  const packet = req.body;
  const trace = [];

  let destination = packet.destination;

  if (isNaN(destination.replace(/\./g, ""))) {
    destination = dns.resolve(destination, trace);
    if (!destination) return res.json(trace);
  }

  let ttl = packet.ttl;

  while (ttl > 0) {
    const route = router.findRoute(destination);

    if (!route) {
      trace.push({
        location: "Router",
        action: "Destination Unreachable"
      });
      return res.json(trace);
    }

    ttl--;

    trace.push({
      location: "Router",
      action: `Forwarded to ${route.nextHop} via ${route.interface} (TTL=${ttl})`
    });

    if (ttl === 0) {
      trace.push({
        location: "Router",
        action: "Time To Live exceeded"
      });
      return res.json(trace);
    }

    if (!firewall.check(packet, trace)) {
      return res.json(trace);
    }

    break;
  }

  res.json(trace);
});

app.listen(3000, () => {
  console.log("Packet Tracer running on http://localhost:3000");
});
