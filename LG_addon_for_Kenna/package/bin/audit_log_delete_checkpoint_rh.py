import traceback

import import_declare_test

from splunktaucclib.rest_handler.admin_external import AdminExternalHandler
from solnlib import log
from solnlib.modular_input import checkpointer
from audit_log_helper import get_input_name, logger_for_input, ADDON_NAME


class AuditLogRestHandlerDeleteCheckpoint(AdminExternalHandler):
    def __init__(self, *args, **kwargs):
        AdminExternalHandler.__init__(self, *args, **kwargs)

    def handleList(self, confInfo):
        AdminExternalHandler.handleList(self, confInfo)

    def handleEdit(self, confInfo):
        AdminExternalHandler.handleEdit(self, confInfo)

    def handleCreate(self, confInfo):
        AdminExternalHandler.handleCreate(self, confInfo)

    def handleRemove(self, confInfo):
        session_key = self.getSessionKey()
        input_name = str(self.callerArgs.id)
        checkpointer_key_name = get_input_name(input_name)  # normalized_input_name
        logger = logger_for_input(checkpointer_key_name)
        logger.info(f"Deleting the checkpoint for input '{input_name}'")
        try:
            kvstore_checkpointer = checkpointer.KVStoreCheckpointer(
                "kenna_checkpointer",
                session_key,
                ADDON_NAME,
            )
            kvstore_checkpointer.delete(checkpointer_key_name)
        except Exception as e:
            log.log_exception(
                logger,
                e,
                "Checkpoint Error",
                msg_before=f"Error while deleting checkpoint for {input_name} input. {traceback.format_exc()}",
            )
        AdminExternalHandler.handleRemove(self, confInfo)
