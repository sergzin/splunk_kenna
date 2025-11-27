import gzip
import http.client
import json
import logging
import urllib.parse
from datetime import datetime, timedelta, timezone

import import_declare_test

from solnlib import conf_manager, log
from solnlib.modular_input import checkpointer
from splunklib import modularinput as smi

ADDON_NAME = "LG_addon_for_Kenna"
DEFAULT_DAYS_AGO = 30


def logger_for_input(input_name: str) -> logging.Logger:
    return log.Logs().get_logger(f"{ADDON_NAME.lower()}_{input_name}")


def get_account_config(session_key: str, account_name: str):
    cfm = conf_manager.ConfManager(
        session_key,
        ADDON_NAME,
        realm=f"__REST_CREDENTIAL__#{ADDON_NAME}#configs/conf-lg_addon_for_kenna_account",
    )
    account_conf_file = cfm.get_conf("lg_addon_for_kenna_account")
    return account_conf_file.get(account_name)


def get_data_from_api(logger: logging.Logger, api_host: str, api_key: str, start_date: datetime, end_date: datetime):
    start = start_date.strftime("%Y-%m-%d")
    end = end_date.strftime("%Y-%m-%d")
    logger.info(f"Getting data from Kenna API for: {start=} - {end=}")

    params = {"start_date": start, "end_date": end}
    query_string = urllib.parse.urlencode(params)
    headers = {
        'Accept': 'application/gzip',
        'User-Agent': 'splunk-sdk-python',
        'X-Risk-Token': api_key,
    }
    url_path = f"/audit_logs?{query_string}"
    connection = http.client.HTTPSConnection(api_host)
    connection.request("GET", url_path, headers=headers)
    response = connection.getresponse()
    logger.info(f"Response code: {response.status}")
    logger.debug(f"Response headers: {response.getheaders()}")
    if response.status == 401:
        logger.error("Unauthorized. Check API key.")
        raise PermissionError("Unauthorized. Check API key.")
    if response.status != 200 and response.headers.get("Content-Type") != 'application/gzip':
        logger.error(f"Error getting audit logs from Kenna API: {response.read()}")
        raise Exception(f"Error getting audit logs from Kenna API: {response.reason}")
    body = response.read()
    logger.debug(f"Response size: {len(body)}")
    text = gzip.decompress(body)
    yield from text.splitlines()


def validate_input(definition: smi.ValidationDefinition):
    return


def stream_events(inputs: smi.InputDefinition, event_writer: smi.EventWriter):
    # inputs.inputs is a Python dictionary object like:
    # {
    #   "audit_log://<input_name>": {
    #     "account": "<account_name>",
    #     "disabled": "0",
    #     "host": "$decideOnStartup",
    #     "index": "<index_name>",
    #     "interval": "<interval_value>",
    #     "python.version": "python3",
    #   },
    # }
    for input_name, input_item in inputs.inputs.items():
        normalized_input_name = get_input_name(input_name)
        logger = logger_for_input(normalized_input_name)
        try:
            session_key = inputs.metadata["session_key"]
            kvstore_checkpointer = checkpointer.KVStoreCheckpointer(
                "kenna_checkpointer",
                session_key,
                ADDON_NAME,
            )
            log_level = conf_manager.get_log_level(
                logger=logger,
                session_key=session_key,
                app_name=ADDON_NAME,
                conf_name="lg_addon_for_kenna_settings",
            )
            logger.setLevel(log_level)
            log.modular_input_start(logger, normalized_input_name)
            conf = get_account_config(session_key, input_item.get("account"))
            api_key = conf.get("api_key")
            api_url = conf.get("api_url")

            checkpointer_key_name = get_input_name(input_name)
            start_date = kvstore_checkpointer.get(checkpointer_key_name)

            if not start_date:
                start_datetime = datetime.now(timezone.utc) - timedelta(days=DEFAULT_DAYS_AGO)
            else:
                # try to parse start_date
                start_datetime = datetime.strptime(start_date, "%Y-%m-%d").replace(tzinfo=timezone.utc)

            # Kenna API require at last one full day ago
            end_datetime = datetime.now(timezone.utc) - timedelta(days=2)

            if start_datetime.date() - end_datetime.date() == timedelta(days=0):
                logger.info(f"Skipping {input_name=}. Data for {start_date} has been ingested already")
                continue

            if start_datetime > end_datetime:
                logger.error(f"Skipping {input_name=}. Data for {start_date=} is unexpected future date.")
                continue

            # if the date difference is 1 day, use end_date as start_date. This prevents ingesting overlapping events
            if abs(start_datetime.date() - end_datetime.date()) == timedelta(days=1):
                logger.info(f"Difference between {start_datetime} and {end_datetime} is 1 day. Using end_date as start_date")
                start_datetime = end_datetime

            data = get_data_from_api(logger, api_url, api_key, start_datetime, end_datetime)
            sourcetype = "kenna:audit_log"
            count = 0
            for line in data:
                try:
                    audit_event = json.loads(line).pop("audit_log_event")
                except json.decoder.JSONDecodeError as je:
                    logger.error(f"Error: {je}. Skipping {line=}. It's not a valid JSON.")
                    continue
                # convert individual event to JSON
                event_data = json.dumps(audit_event)
                # parse time and convert it to epoch timestamp
                event_time = datetime.strptime(
                    audit_event['occurred_at'], '%Y-%m-%d %H:%M:%S UTC'
                ).timestamp()
                event_writer.write_event(
                    smi.Event(
                        data=event_data,
                        index=input_item.get("index"),
                        sourcetype=sourcetype,
                        time=f"{event_time:.3f}"  # format to add 3 digits after dot
                    )
                )
                count += 1

            # after processing data save last end date.
            new_checkpoint = end_datetime.strftime("%Y-%m-%d")
            # push new checkpoint to kvstore
            kvstore_checkpointer.update(checkpointer_key_name, new_checkpoint)

            log.events_ingested(
                logger,
                input_name,
                sourcetype,
                count,
                input_item.get("index"),
                account=input_item.get("account"),
            )
            log.modular_input_end(logger, normalized_input_name)
        except Exception as e:
            log.log_exception(logger, e, type(e).__name__,
                              msg_before=f"Exception raised while ingesting data for {input_name} ")
    # end for


def get_input_name(input_name: str) -> str:
    # `input_name` is a string like "example://<input_name>".
    return input_name.split("://")[-1]
