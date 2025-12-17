const fs = require("fs");
const ip = require("ip");

class Router {
  constructor(path) {
    this.routes = JSON.parse(fs.readFileSync(path));
  }

  findRoute(destIp) {
    let bestRoute = null;
    let maxMask = -1;

    for (const route of this.routes) {
      const [network, mask] = route.cidr.split("/");
      if (ip.cidrSubnet(route.cidr).contains(destIp)) {
        if (parseInt(mask) > maxMask) {
          maxMask = parseInt(mask);
          bestRoute = route;
        }
      }
    }
    return bestRoute;
  }
}

module.exports = Router;
