import { getClient } from '@/utils/appmeshClient'
import { buildRunDefinition, createRunToken, isRunAppTemplate, runLifecycleSeconds } from '@/utils/dockerApp'

const MAX_DELETE_ATTEMPTS = 5

function appendToConsole(vueComp, content) {
  vueComp.output += typeof content === 'object' ? JSON.stringify(content, null, 2) : String(content)
  vueComp.$nextTick(() => {
    const el = vueComp.$refs.out
    if (el) el.scrollTop = el.scrollHeight
  })
}

export default {
  // Registered apps for the dropdown; auto-select a sensible default (prefer "ping").
  getRegisteredApps(vueComp) {
    vueComp.appsLoading = true
    getClient().listApps().then(data => {
      // system apps are rejected as run templates; keepalive and restart
      // behavior templates never finish on their own (same rule as CLI `run -a`)
      vueComp.apps = data.filter(isRunAppTemplate)
      vueComp.appsLoading = false
      if (!vueComp.selectedApp && vueComp.apps.length) {
        const ping = vueComp.apps.find(a => a.name === 'ping')
        vueComp.selectedApp = ping ? ping.name : vueComp.apps[0].name
      }
    }, () => {
      vueComp.appsLoading = false
    })
  },

  // Run a registered app by name or an ad-hoc Docker image. Sync buffers output
  // until the run ends; both modes keep the run handle so Stop can delete it.
  runByName(vueComp) {
    let definition
    try {
      definition = buildRunDefinition(vueComp.runMode, vueComp.selectedApp, vueComp.dockerForm)
    } catch (e) {
      appendToConsole(vueComp, `# Failed: ${e.message}\n`)
      return
    }
    const token = createRunToken()
    vueComp.runToken = token
    vueComp.stopped = false
    vueComp.runningApp = ""
    vueComp.running = true
    const owned = () => vueComp.runToken === token
    const label = vueComp.runMode === 'docker'
      ? `docker ${vueComp.dockerForm.image.trim()}`
      : vueComp.selectedApp
    appendToConsole(vueComp, `# run ${label}\n`)

    const buffered = vueComp.isSync ? [] : null
    const outputHandler = (content) => {
      if (!owned()) return
      if (buffered) {
        buffered.push(String(content))
        return
      }
      appendToConsole(vueComp, content)
    }
    const flush = () => {
      if (buffered && buffered.length) {
        appendToConsole(vueComp, buffered.join(''))
        buffered.length = 0
      }
    }

    getClient().runAppNowait(definition, vueComp.timeout, runLifecycleSeconds(vueComp.timeout))
      .then((run) => {
        if (!owned()) {
          // Stop clicked before the create response arrived.
          getClient().deleteApp(run.appName).catch(() => {})
          return null
        }
        vueComp.runningApp = run.appName
        return run.wait(outputHandler).then((exitCode) => {
          if (!owned()) return null
          flush()
          if (exitCode !== null) appendToConsole(vueComp, `# exit ${exitCode}\n`)
          return exitCode
        })
      })
      .catch((e) => {
        if (!owned()) return
        flush()
        appendToConsole(vueComp, '# Failed: ' + e.message + '\n')
      })
      .finally(() => {
        if (!owned()) return
        flush()
        vueComp.running = false
        vueComp.runningApp = ""
        vueComp.stopped = false
        vueComp.runToken = null
      })
  },

  stop(vueComp) {
    if (!vueComp.running || vueComp.stopped) return
    const appName = vueComp.runningApp
    vueComp.stopped = true
    vueComp.runToken = null
    // A create response that lands after Stop deletes its run there; otherwise
    // delete the known run name, retrying briefly if it is still registering.
    const remove = (attempt) => {
      getClient().deleteApp(appName).then((removed) => {
        if (!removed && attempt < MAX_DELETE_ATTEMPTS) setTimeout(() => remove(attempt + 1), 120)
      }).catch(() => {})
    }
    if (appName) remove(0)
    appendToConsole(vueComp, '# Terminated\n')
    vueComp.running = false
    vueComp.runningApp = ""
  },
}
