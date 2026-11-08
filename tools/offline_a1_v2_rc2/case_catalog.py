"""Frozen engineering denominator, never an execution or acceptance receipt."""
ORIGINAL_IDS = ['P' + str(i).zfill(2) for i in range(1, 9)] + ['N' + str(i).zfill(2) for i in range(1, 25)]
FRAMING_IDS = ['F' + str(i).zfill(2) for i in range(1, 21)]
IDS = ORIGINAL_IDS + FRAMING_IDS
SUITE = 'offline-a1-rc2-engineering52/v1'
GROUPS = {'original_contract32': ORIGINAL_IDS, 'strict_framing20': FRAMING_IDS}
