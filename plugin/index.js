import { Plugin } from "@opencode/plugin"
import { setupZoro } from "./lib/plugin.js"

export default Plugin.define({
  id: "zoro",
  async setup(ctx) {
    return setupZoro(ctx)
  },
})
