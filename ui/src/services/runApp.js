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
  getRegisteredApps(vueComp) {
    vueComp.appsLoading = true
    getClient().listApps().then(data => {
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
