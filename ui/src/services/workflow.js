import { getClient, getWorkflowToken } from '@/utils/appmeshClient'
import { ElMessage } from 'element-plus'

const TRIGGER_APP = 'workflow'

function parse(raw) {
  if (typeof raw !== 'string') return raw
  try {
    return JSON.parse(raw)
  } catch {
    return { status: 'error', message: raw }
  }
}

function isAuthError(res) {
  return res && res.status === 'error' && /token|auth|unauthor|expired|forbidden/i.test(res.message || '')
}

async function send(action, extra, timeout, token) {
  const raw = await getClient().runTask(TRIGGER_APP, { action, token, ...extra }, timeout)
  return parse(raw)
}

async function call(action, extra = {}, timeout = 60) {
  let token = await getWorkflowToken()
  let res = await send(action, extra, timeout, token)

  if (isAuthError(res)) {
    token = await getWorkflowToken()
    if (token) res = await send(action, extra, timeout, token)
  }

  if (!res || res.status === 'error') {
    throw new Error((res && res.message) || 'Workflow request failed')
  }
  return res
}

export default {

  listWorkflows(vueComp) {
    vueComp.listLoading = true
    call('workflow_list', {}).then(
      res => {
        vueComp.list = res.data || []
        vueComp.listError = false
        vueComp.listLoading = false
      },
      () => {
        vueComp.listError = true
        vueComp.listLoading = false
      }
    )
  },


  getWorkflow(vueComp, workflow) {
    return call('workflow_get', { workflow }).then(res => res.data)
  },

  getInputs(vueComp, workflow) {
    return call('workflow_inputs', { workflow }).then(res => res.data || {})
  },

  listRuns(vueComp, workflow) {
    return call('runs', { workflow }).then(res => res.data || [])
  },

  getRunDetail(vueComp, workflow, runId) {
    return call('run_detail', { workflow, run_id: runId }, 120).then(res => res.data)
  },

  getLog(vueComp, workflow, runId) {
    return call('log', { workflow, run_id: runId }, 120).then(res => res.data)
  },

  getStepLog(vueComp, workflow, runId, job, step) {
    return call('step_log', { workflow, run_id: runId, job, step }, 120).then(res => res.data)
  },


  addWorkflow(vueComp, workflow, content) {
    return call('workflow_add', { workflow, content }).then(res => {
      ElMessage.success(res.message || 'workflow registered')
      return res
    })
  },

  removeWorkflow(vueComp, workflow) {
    return call('workflow_rm', { workflow }).then(res => {
      ElMessage.success(res.message || 'workflow removed')
      return res
    })
  },

  run(vueComp, workflow, inputs) {
    return call('run', { workflow, inputs }, 60).then(res => {
      const id = res.data && res.data.run_id
      ElMessage.success(`Run started: ${id}`)
      return res
    })
  },

  cancel(vueComp, workflow, runId) {
    return call('cancel', { workflow, run_id: runId }).then(res => {
      ElMessage.success(res.message || 'cancelled')
      return res
    })
  },

  rerun(vueComp, workflow, runId) {
    return call('rerun', { workflow, run_id: runId }, 60).then(res => {
      const id = res.data && res.data.run_id
      ElMessage.success(`Rerun started: ${id}`)
      return res
    })
  },
}
