from dataclasses import asdict, dataclass, field


@dataclass
class FindingData:
    category: str
    severity: str
    title: str
    description: str = ""
    evidence: dict = field(default_factory=dict)
    score: int = 0

    def as_dict(self):
        return asdict(self)
