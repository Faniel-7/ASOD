from security.filtering.policy import apply_filtering_policy
from security.parsers.message import MAX_MESSAGE_SIZE, SyntheticMessage
from security.parsers.parser import MessageParseError, parse_message


def create_synthetic_messages():
    return [
        (
            "Normal message",
            SyntheticMessage("binary_sms", b"Hello ASOD", 10),
        ),
        (
            "Empty message",
            SyntheticMessage("binary_sms", b"", 0),
        ),
        (
            "Near size limit",
            SyntheticMessage(
                "binary_sms",
                b"A" * int(MAX_MESSAGE_SIZE * 0.95),
                int(MAX_MESSAGE_SIZE * 0.95),
            ),
        ),
        (
            "Inconsistent length",
            SyntheticMessage("binary_sms", b"Hello", 20),
        ),
    ]


def run_simulation():
    messages = create_synthetic_messages()

    print("=" * 55)
    print("ASOD - SYNTHETIC MESSAGE SIMULATOR")
    print("=" * 55)

    for name, message in messages:
        print(f"\nScenario: {name}")

        try:
            parsed_message = parse_message(message)
            result = apply_filtering_policy(parsed_message)

            print(f"Decision: {result.decision.value}")

            for reason in result.reasons:
                print(f"Reason: {reason}")

        except MessageParseError as error:
            print("Decision: REJECT")
            print(f"Reason: {error}")

    print("\n" + "=" * 55)
    print("Simulation completed. No real messages were sent.")
    print("=" * 55)


if __name__ == "__main__":
    run_simulation()
