class ReviewBase:
    def execute(current, envelope):
        return current.review(envelope)
    def review(current, envelope):
        return None
class LeafPreview(ReviewBase):
    def review(current, envelope):
        return open("catalogue.txt")
class SummaryPreview(ReviewBase):
    def review(current, envelope):
        return open("summary.txt")
