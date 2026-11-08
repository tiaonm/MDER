"""Pure comparison identity: two fields on one line are still two sources."""


def point(location):
    if location is None:
        return None
    start,end=location['start'],location['end']
    return (location['path'],location['sha256'],start['line'],start['col'],start['offset'],
            end['line'],end['col'],end['offset'])


def identity(row):
    sink={'path':row['source']['path'],'sha256':row['source']['sha256'],'start':row['start'],'end':row['end']}
    model=row.get('source_model')
    return (row['rule_id'],point(sink),point(row.get('input_location')),
            (model['id'],model['target'])if model else None)


def expected_matches(observations,expected):
    matching=[row for row in observations if row['rule_id']==expected['rule']and row['source']['path']==expected['path']and row['start']['line']==expected['line']]
    if 'input_path'in expected:
        matching=[row for row in matching if (row['input_location']['path']if row['input_location']else None)==expected['input_path']
                  and (row['input_location']['start']['line']if row['input_location']else None)==expected['input_line']]
    targets={row['source_model']['target']for row in matching if row.get('source_model')}
    unique={identity(row)for row in matching}
    return len(unique)>=expected.get('min_count',1)and set(expected.get('source_targets',()))<=targets
