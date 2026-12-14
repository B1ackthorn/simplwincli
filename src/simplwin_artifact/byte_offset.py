def first_difference(before: bytes, after: bytes) -> int:
    limit = min(len(before), len(after))
    for start in range(0, limit, 65536):
        end = min(start + 65536, limit)
        if before[start:end] != after[start:end]:
            return next(i for i in range(start, end) if before[i] != after[i])
    return limit
