const fs = require("fs");
const ip = require("ip");

class Firewall {
  constructor(path) {
    this.rules = JSON.parse(fs.readFileSync(path));
  }

  check(packet, trace) {
    for (const rule of this.rules) {
      if (rule.protocol !== packet.protocol) continue;
      if (!ip.cidrSubnet(rule.source).contains(packet.source_ip)) continue;
      if (rule.port !== packet.destination_port) continue;

      if (rule.action === "deny") {
        trace.push({
          location: "Firewall",
          action: `Blocked by rule #${rule.id}`
        });
        return false;
      }

      trace.push({
        location: "Firewall",
        action: `Allowed by rule #${rule.id}`
      });
      return true;
    }
    return true;
  }
}

module.exports = Firewall;
