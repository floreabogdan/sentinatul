<?php
declare(strict_types=1);

namespace Vendor\Module\Controller\Index;

use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\View\Result\PageFactory;

class Index implements HttpGetActionInterface
{
    public function __construct(private PageFactory $pageFactory)
    {
    }

    public function execute()
    {
        $data = base64_encode(json_encode(['a' => 1]));
        $page = $this->pageFactory->create();
        $page->getConfig()->getTitle()->set(__('Hello %1', $data));
        return $page;
    }
}
